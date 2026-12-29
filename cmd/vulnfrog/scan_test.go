package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/analyzer"
	"github.com/lilfrogdev/vulnfrog/internal/collectors"
	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func scanTestClearTLSEnv(t *testing.T) {
	t.Helper()
	if old, ok := os.LookupEnv("VULNFROG_CLIENT_TLS_MIN_VERSION"); ok {
		if err := os.Unsetenv("VULNFROG_CLIENT_TLS_MIN_VERSION"); err != nil {
			t.Fatalf("unset tls env: %v", err)
		}
		t.Cleanup(func() { _ = os.Setenv("VULNFROG_CLIENT_TLS_MIN_VERSION", old) })
	}
}

func scanTestArgsContainPair(args []string, flag, value string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == flag && args[i+1] == value {
			return true
		}
	}
	return false
}

func scanTestArgsContainOption(args []string, option string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" && args[i+1] == option {
			return true
		}
	}
	return false
}

func TestValidateScanSSHOptionsInjectionRejection(t *testing.T) {
	invalidTargets := []string{
		"-oProxyCommand=id",
		"user@-host",
		"-user@host",
		"root",
		"root@host@extra",
		"@host",
		"root@",
		"root@host;id",
		"root@host$(whoami)",
		"root@host`id`",
		"root@host|cat",
		"root@ho st",
		"root@host\n",
	}
	for _, target := range invalidTargets {
		err := validateScanSSHOptions(scanSSHOptions{Target: target, Port: 22})
		if err == nil {
			t.Errorf("validateScanSSHOptions(%q) = nil, want error", target)
		}
	}
	for _, port := range []int{0, -1, 65536} {
		err := validateScanSSHOptions(scanSSHOptions{Target: "ubuntu@10.0.0.5", Port: port})
		if err == nil {
			t.Errorf("validateScanSSHOptions(port=%d) = nil, want error", port)
		}
	}
	for _, identity := range []string{"-i", "key\nfile", "key\x00file"} {
		err := validateScanSSHOptions(scanSSHOptions{Target: "ubuntu@10.0.0.5", Port: 22, Identity: identity})
		if err == nil {
			t.Errorf("validateScanSSHOptions(identity=%q) = nil, want error", identity)
		}
	}

	valid := []scanSSHOptions{
		{Target: "ubuntu@10.0.0.5", Port: 22},
		{Target: "admin@web-1.example.com", Port: 2222, Identity: "/home/user/.ssh/id_ed25519", Timeout: 30 * time.Second},
	}
	for _, opts := range valid {
		if err := validateScanSSHOptions(opts); err != nil {
			t.Errorf("validateScanSSHOptions(%+v) = %v, want nil", opts, err)
		}
	}

	opts := scanSSHOptions{
		Target:   "admin@web-1.example.com",
		Port:     2222,
		Identity: "/home/user/.ssh/id_ed25519",
		Timeout:  5 * time.Second,
	}
	script := "printf '%s\\n' '===VF_FALLBACK==='"
	args := buildScanSSHArgs(opts, script)
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	if separator < 0 {
		t.Fatalf("args %q missing -- separator before target", args)
	}
	if separator+2 >= len(args) || args[separator+1] != opts.Target || args[separator+2] != script {
		t.Fatalf("args after -- = %q, want target then script", args[separator+1:])
	}
	if !scanTestArgsContainPair(args, "-p", "2222") {
		t.Fatalf("args %q missing separate -p 2222", args)
	}
	if !scanTestArgsContainPair(args, "-i", opts.Identity) {
		t.Fatalf("args %q missing separate -i identity", args)
	}
	if !scanTestArgsContainOption(args, "BatchMode=yes") {
		t.Fatalf("args %q missing BatchMode=yes", args)
	}
	connectTimeout := false
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" && strings.HasPrefix(args[i+1], "ConnectTimeout=") && args[i+1] != "ConnectTimeout=" {
			connectTimeout = true
		}
	}
	if !connectTimeout {
		t.Fatalf("args %q missing ConnectTimeout option", args)
	}
	if args[len(args)-1] != script || args[separator+1] != opts.Target {
		t.Fatalf("target and script must be separate argv items: %q", args)
	}
}

func TestCmdScanFlagValidation(t *testing.T) {
	scanTestClearTLSEnv(t)
	cases := []struct {
		name string
		args []string
	}{
		{"ssh-port without target", []string{"scan", "--ssh-port", "2222"}},
		{"ssh-identity without target", []string{"scan", "--ssh-identity", "/tmp/id_ed25519"}},
		{"sudo without target", []string{"scan", "--sudo"}},
		{"multiple targets", []string{"scan", "user@host1", "user@host2"}},
		{"negative top", []string{"scan", "--top", "-1", "--offline"}},
		{"zero timeout", []string{"scan", "--timeout", "0s", "--offline"}},
		{"negative timeout", []string{"scan", "--timeout", "-1s", "--offline"}},
		{"invalid tls version", []string{"scan", "--client-tls-min-version", "1.0", "--offline"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := runBinary("vulnfrog", tc.args, &out, &errOut)
			if code != 2 {
				t.Fatalf("exit code = %d, want 2; stdout=%q stderr=%q", code, out.String(), errOut.String())
			}
		})
	}
}

func TestParseRemoteScanOutputSecretFreeProcesses(t *testing.T) {
	raw := strings.Join([]string{
		"===VF_FALLBACK===",
		"===VF_SECTION:HOST===",
		"os=Linux",
		"kernel=6.8.0-45-generic",
		"arch=x86_64",
		"hostname=proc-host",
		"===VF_SECTION:PROCS===",
		"100 0 sshd",
		"101 0 python3 --api-key=SUPERSECRET_TOKEN_12345 password=hunter2",
		"102 1001 redis-server *:6379 --requirepass hunter2",
	}, "\n")
	facts, _, err := parseRemoteScanOutput([]byte(raw), "ubuntu@proc-host")
	if err != nil {
		t.Fatalf("parseRemoteScanOutput: %v", err)
	}
	if len(facts.Processes) != 3 {
		t.Fatalf("processes = %+v, want 3", facts.Processes)
	}
	for _, proc := range facts.Processes {
		if proc.Args != "" {
			t.Fatalf("process %d args = %q, want empty", proc.PID, proc.Args)
		}
	}
	if facts.Processes[1].PID != 101 || facts.Processes[1].User != "0" || facts.Processes[1].Comm != "python3" {
		t.Fatalf("adversarial process parsed as %+v", facts.Processes[1])
	}
	encoded, err := json.Marshal(facts)
	if err != nil {
		t.Fatalf("marshal facts: %v", err)
	}
	for _, secret := range []string{"SUPERSECRET_TOKEN_12345", "hunter2", "requirepass"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("serialized facts leaked process secret %q: %s", secret, encoded)
		}
	}
}

func TestCollectRemoteSSHAgentPresentAndZeroInstallFallback(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("agent present", func(t *testing.T) {
		want := models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "agent-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04",
				Kernel: "6.8.0-45-generic", Arch: "amd64", IPs: []string{"10.0.0.5"},
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true,
			}},
			SSH:      models.SSHConfig{Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
			Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		}
		payload := want
		oversizedProcesses := make([]models.ProcessInfo, maxScanSSHProcesses+5)
		for i := range oversizedProcesses {
			oversizedProcesses[i] = models.ProcessInfo{PID: i + 1, User: "0", Comm: "python3", Args: "python3 --token=SUPERSECRET"}
		}
		payload.Processes = oversizedProcesses
		oversizedContainers := make([]models.DockerContainer, maxScanSSHContainers+3)
		for i := range oversizedContainers {
			oversizedContainers[i] = models.DockerContainer{ID: "c", Name: "web", Image: "nginx:latest", State: "running"}
		}
		payload.Docker.Containers = oversizedContainers
		encoded, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal agent facts: %v", err)
		}
		stdout := append([]byte("===VF_AGENT_JSON===\n"), encoded...)

		opts := scanSSHOptions{Target: "ubuntu@agent-host", Port: 22, Timeout: 10 * time.Second}
		var gotArgs []string
		var gotMax int
		facts, _, err := collectRemoteSSH(context.Background(), opts, func(_ context.Context, args []string, maxStdout int) ([]byte, string, bool, error) {
			gotArgs = append([]string(nil), args...)
			gotMax = maxStdout
			return stdout, "", false, nil
		})
		if err != nil {
			t.Fatalf("collectRemoteSSH agent: %v", err)
		}
		if !reflect.DeepEqual(facts.Host, want.Host) || !reflect.DeepEqual(facts.Ports, want.Ports) ||
			!reflect.DeepEqual(facts.SSH, want.SSH) || !reflect.DeepEqual(facts.Packages, want.Packages) {
			t.Fatalf("agent facts = %+v, want base fields %+v", facts, want)
		}
		if len(facts.Processes) != maxScanSSHProcesses {
			t.Fatalf("agent processes = %d, want capped %d", len(facts.Processes), maxScanSSHProcesses)
		}
		for _, proc := range facts.Processes {
			if proc.Args != "" {
				t.Fatalf("agent process args not cleared: %+v", proc)
			}
		}
		if len(facts.Docker.Containers) != maxScanSSHContainers {
			t.Fatalf("agent containers = %d, want capped %d", len(facts.Docker.Containers), maxScanSSHContainers)
		}
		for _, name := range []string{"processes", "docker"} {
			rep, ok := facts.CollectorReports[name]
			if !ok || rep.Status != models.CollectorStatusPartial || !rep.Truncated || rep.Authoritative {
				t.Fatalf("%s collector report = %+v (ok=%v), want partial truncated non-authoritative", name, rep, ok)
			}
		}
		factsJSON, err := json.Marshal(facts)
		if err != nil {
			t.Fatalf("marshal sanitized agent facts: %v", err)
		}
		if strings.Contains(string(factsJSON), "SUPERSECRET") {
			t.Fatalf("sanitized agent facts leaked process secret: %s", factsJSON)
		}
		if gotMax != maxScanSSHOutputBytes || maxScanSSHOutputBytes != 16<<20 {
			t.Fatalf("max stdout = %d (const %d), want %d", gotMax, maxScanSSHOutputBytes, 16<<20)
		}
		defaultScript := buildRemoteScanScript(false)
		if strings.Contains(defaultScript, "sudo -n") {
			t.Fatal("default remote scan script must not use sudo -n")
		}
		if len(gotArgs) == 0 || strings.Contains(gotArgs[len(gotArgs)-1], "sudo -n") {
			t.Fatalf("default scan args unexpectedly include sudo: %q", gotArgs)
		}

		sudoScript := buildRemoteScanScript(true)
		if !strings.Contains(sudoScript, "sudo -n") {
			t.Fatal("sudo remote scan script must include sudo -n when requested")
		}
		sudoOpts := opts
		sudoOpts.UseSudo = true
		var sudoArgs []string
		if _, _, err := collectRemoteSSH(context.Background(), sudoOpts, func(_ context.Context, args []string, _ int) ([]byte, string, bool, error) {
			sudoArgs = append([]string(nil), args...)
			return stdout, "", false, nil
		}); err != nil {
			t.Fatalf("collectRemoteSSH sudo: %v", err)
		}
		if len(sudoArgs) == 0 || !strings.Contains(sudoArgs[len(sudoArgs)-1], "sudo -n") {
			t.Fatal("UseSudo scan must pass script that includes sudo -n")
		}
	})

	t.Run("zero install fallback", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"kernel=6.8.0-45-generic",
			"arch=x86_64",
			"hostname=web-prod-1",
			"===VF_SECTION:OS_RELEASE===",
			`ID=ubuntu`,
			`VERSION_ID="24.04"`,
			`PRETTY_NAME="Ubuntu 24.04.1 LTS"`,
			"===VF_SECTION:UPTIME===",
			"87654.32 12345.00",
			"===VF_SECTION:IPS===",
			"10.20.30.40 fe80::1 127.0.0.1",
			"===VF_SECTION:PKG_DPKG_QUERY===",
			"openssl\t3.0.2-0ubuntu1\tamd64\tinstall ok installed\topenssl\tUbuntu\tUbuntu Developers",
			"nginx\t1.24.0-2ubuntu7\tamd64\tinstall ok installed\tnginx\tUbuntu\tUbuntu Developers",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))`,
			`tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=202,fd=6))`,
			"===VF_SECTION:SSHD_T===",
			"port 22",
			"permitrootlogin yes",
			"passwordauthentication yes",
			"pubkeyauthentication yes",
			"===VF_SECTION:SSHD_CONFIG===",
			"---FILE:/etc/ssh/sshd_config---",
			"Port 22",
			"PermitRootLogin yes",
			"PasswordAuthentication yes",
			"PubkeyAuthentication yes",
			"===VF_SECTION:FW_UFW===",
			"Status: inactive",
			"===VF_SECTION:FW_NFT===",
			"===VF_SECTION:FW_IPTABLES===",
			"===VF_SECTION:FW_FIREWALLD===",
			"===VF_SECTION:PROCS===",
			"101 0 sshd",
			"202 0 redis-server",
			"303 0 dockerd",
			"===VF_SECTION:CONTAINERS===",
			"abc123def456\tweb\tnginx:latest\trunning\t0.0.0.0:8080->80/tcp",
		}, "\n")

		opts := scanSSHOptions{Target: "ubuntu@web-prod-1", Port: 22, Timeout: 10 * time.Second}
		facts, notes, err := collectRemoteSSH(context.Background(), opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
			return []byte(raw), "", false, nil
		})
		if err != nil {
			t.Fatalf("collectRemoteSSH fallback: %v", err)
		}
		if len(notes) != 0 {
			t.Fatalf("unexpected notes: %v", notes)
		}
		if facts.Host.Hostname != "web-prod-1" || facts.Host.OS != "linux" || facts.Host.Arch != "amd64" {
			t.Fatalf("host = %+v", facts.Host)
		}
		if facts.Host.Kernel != "6.8.0-45-generic" || facts.Host.Distro != "ubuntu" || facts.Host.DistroVersion != "24.04" {
			t.Fatalf("host metadata = %+v", facts.Host)
		}
		if facts.Host.UptimeSeconds != 87654 {
			t.Fatalf("uptime = %d, want 87654", facts.Host.UptimeSeconds)
		}
		if !reflect.DeepEqual(facts.Host.IPs, []string{"10.20.30.40"}) {
			t.Fatalf("ips = %v, want [10.20.30.40]", facts.Host.IPs)
		}

		var openssl *models.PackageInfo
		for i := range facts.Packages {
			if facts.Packages[i].Name == "openssl" {
				openssl = &facts.Packages[i]
			}
		}
		if openssl == nil || openssl.Version != "3.0.2-0ubuntu1" || openssl.Ecosystem != "Ubuntu:24.04" || openssl.Manager != "dpkg" {
			t.Fatalf("openssl package = %+v, all=%+v", openssl, facts.Packages)
		}
		if len(facts.Packages) != 2 {
			t.Fatalf("packages = %+v, want 2", facts.Packages)
		}

		if facts.Firewall.Backend != "ufw" || facts.Firewall.Active {
			t.Fatalf("firewall = %+v, want inactive ufw", facts.Firewall)
		}
		if !facts.SSH.Present || facts.SSH.Port != 22 || facts.SSH.PermitRootLogin != "yes" || facts.SSH.PasswordAuthentication != "yes" {
			t.Fatalf("ssh = %+v", facts.SSH)
		}
		if len(facts.Ports) != 2 {
			t.Fatalf("ports = %+v, want 2", facts.Ports)
		}
		ports := map[int]models.ListeningSocket{}
		for _, socket := range facts.Ports {
			ports[socket.Port] = socket
		}
		if sshPort, ok := ports[22]; !ok || !sshPort.Public || sshPort.Process != "sshd" {
			t.Fatalf("port 22 = %+v", ports[22])
		}
		if redisPort, ok := ports[6379]; !ok || !redisPort.Public || redisPort.Process != "redis-server" {
			t.Fatalf("port 6379 = %+v", ports[6379])
		}

		if !facts.Docker.Available || len(facts.Docker.Containers) != 1 {
			t.Fatalf("docker = %+v, want one available container", facts.Docker)
		}
		container := facts.Docker.Containers[0]
		if container.ID != "abc123def456" || container.Name != "web" || container.Image != "nginx:latest" || container.State != "running" {
			t.Fatalf("container = %+v", container)
		}
		if len(container.Ports) != 1 || container.Ports[0].HostIP != "0.0.0.0" ||
			container.Ports[0].HostPort != 8080 || container.Ports[0].ContainerPort != 80 || container.Ports[0].Protocol != "tcp" {
			t.Fatalf("container ports = %+v", container.Ports)
		}
		if len(facts.Processes) != 3 {
			t.Fatalf("processes = %+v, want 3", facts.Processes)
		}
		for _, proc := range facts.Processes {
			if proc.Args != "" {
				t.Fatalf("process args leaked: %+v", proc)
			}
		}
		if report, ok := facts.CollectorReports["firewall"]; !ok || report.Status != models.CollectorStatusComplete || !report.Authoritative {
			t.Fatalf("firewall collector report = %+v", report)
		}

		deps := scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				t.Error("SSH scan must not invoke local collector")
				return models.SnapshotFacts{}
			},
			collectSSH: func(ctx context.Context, sshOpts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, sshOpts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return []byte(raw), "", false, nil
				})
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("offline scan without bundle must not construct OSV client")
				return nil
			},
			now: func() time.Time { return now },
		}
		brief, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@web-prod-1", Offline: true, Top: 0, SSHPort: 22, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err != nil {
			t.Fatalf("runScan fallback: %v", err)
		}
		if brief.Mode != "ssh" || brief.Target != "ubuntu@web-prod-1" || brief.Hostname != "web-prod-1" {
			t.Fatalf("brief identity = %+v", brief)
		}
		if brief.Checks.Packages != 2 || brief.Checks.Ports != 2 || brief.Checks.Containers != 1 || !brief.Checks.SSHChecked || !brief.Checks.FirewallCheck {
			t.Fatalf("brief checks = %+v", brief.Checks)
		}
		if brief.Checks.AttackPaths == 0 || brief.Checks.ReachableRisk == 0 || brief.TotalRisks == 0 || len(brief.TopRisks) == 0 {
			t.Fatalf("expected real analyzer risks and attack paths: checks=%+v brief=%+v", brief.Checks, brief)
		}
		attackPathFound := false
		for _, risk := range brief.TopRisks {
			if risk.Kind == "attack_path" {
				attackPathFound = true
			}
		}
		if !attackPathFound {
			t.Fatalf("expected attack path risk, got %+v", brief.TopRisks)
		}
		if brief.Checks.FilteredFindings > brief.Checks.TotalFindings {
			t.Fatalf("filtered findings exceed total findings: %+v", brief.Checks)
		}
	})

	t.Run("unreadable firewall without sudo", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"kernel=6.8.0-45-generic",
			"arch=x86_64",
			"hostname=firewall-host",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))`,
			"===VF_SECTION:FW_UFW===",
			"===VF_SECTION:FW_NFT===",
			"===VF_SECTION:FW_IPTABLES===",
			"===VF_SECTION:FW_FIREWALLD===",
		}, "\n")
		facts, warnings, err := parseRemoteScanOutput([]byte(raw), "ubuntu@firewall-host")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		report, ok := facts.CollectorReports["firewall"]
		if !ok || report.Status != models.CollectorStatusUnavailable || report.Authoritative {
			t.Fatalf("firewall report = %+v (ok=%v), want unavailable and non-authoritative", report, ok)
		}
		noteFound := false
		for _, warning := range warnings {
			if warning == "firewall unavailable: port exposure assumes no host firewall" {
				noteFound = true
			}
		}
		if !noteFound {
			t.Fatalf("warnings = %v, want unavailable firewall note", warnings)
		}

		policy := models.DefaultPolicy("scan")
		policy.EnableOSV = false
		host := models.Host{ID: "scan-host", WorkspaceID: "scan", Hostname: "firewall-host", Status: models.HostStatusOnline}
		snap := models.Snapshot{ID: "scan-snapshot", WorkspaceID: "scan", HostID: host.ID, Facts: facts}
		result := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, policy, nil)
		for _, finding := range result.Findings {
			if finding.RuleID == analyzer.RuleFirewallInactive {
				t.Fatalf("unreadable firewall produced false-positive %s relying on non-authoritative report", finding.RuleID)
			}
		}
	})

	t.Run("truncated output", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"kernel=6.8.0",
			"arch=x86_64",
			"hostname=truncated-host",
			"===VF_SECTION:FW_UFW===",
			"Status: inactive",
		}, "\n")
		opts := scanSSHOptions{Target: "ubuntu@truncated-host", Port: 22, Timeout: 10 * time.Second}
		_, notes, err := collectRemoteSSH(context.Background(), opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
			return []byte(raw), "", true, nil
		})
		if err != nil {
			t.Fatalf("collectRemoteSSH truncated: %v", err)
		}
		found := false
		for _, note := range notes {
			if strings.Contains(strings.ToLower(note), "truncat") {
				found = true
			}
		}
		if !found {
			t.Fatalf("truncated output notes = %v, want truncation note", notes)
		}
	})
}

func TestRunScanLocalOfflineAndJSONContract(t *testing.T) {
	scanTestClearTLSEnv(t)
	t.Run("deterministic json contract", func(t *testing.T) {
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "local-contract-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
			Packages: []models.PackageInfo{{
				Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}
		deps := scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				return facts
			},
			collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
				t.Error("local scan must not invoke SSH collector")
				return models.SnapshotFacts{}, nil, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("offline scan without bundle must not construct OSV client")
				return nil
			},
			now: func() time.Time { return now },
		}
		brief, err := runScan(context.Background(), scanOptions{
			Offline: true, Top: 0, Timeout: 20 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err != nil {
			t.Fatalf("runScan local offline: %v", err)
		}
		if brief.Mode != "local" || !brief.Offline || brief.Hostname != "local-contract-host" {
			t.Fatalf("brief identity = %+v", brief)
		}
		if brief.PostureScore < 0 || brief.PostureScore > 100 {
			t.Fatalf("posture score = %d, want 0..100", brief.PostureScore)
		}
		encoded, err := json.Marshal(brief)
		if err != nil {
			t.Fatalf("encode scan brief: %v", err)
		}
		var decoded SecurityBrief
		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatalf("decode scan json: %v\n%s", err, encoded)
		}
		if decoded.Mode != "local" || !decoded.Offline || decoded.TopRisks == nil {
			t.Fatalf("scan json mode/offline/top_risks = %q/%v/%v", decoded.Mode, decoded.Offline, decoded.TopRisks)
		}
		if !bytes.Contains(encoded, []byte(`"top_risks":[`)) {
			t.Fatalf("scan json top_risks must be non-null array: %s", encoded)
		}
		var rendered bytes.Buffer
		RenderSecurityBrief(&rendered, brief, false)
		human := rendered.String()
		for _, want := range []string{
			"Vulnfrog Security Brief:",
			"Posture:",
			"Checked",
			"Next: continuous monitoring + verified cases + MCP -> vulnfrog setup",
		} {
			if !strings.Contains(human, want) {
				t.Fatalf("human scan output missing %q:\n%s", want, human)
			}
		}
		if strings.ContainsRune(human, '\u2014') || strings.ContainsRune(human, '\u2013') {
			t.Fatalf("human scan output contains em/en dash:\n%s", human)
		}
	})

	t.Run("deterministic cli smoke", func(t *testing.T) {
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "cli-smoke-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
			Packages: []models.PackageInfo{{
				Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
			}},
			CollectorReports: map[string]models.CollectorReport{
				"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true},
				"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
			},
		}
		deps := scanDeps{
			localOS: "linux",
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				return facts
			},
			collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
				t.Error("local scan must not invoke SSH collector")
				return models.SnapshotFacts{}, nil, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("offline scan without bundle must not construct OSV client")
				return nil
			},
			now: func() time.Time { return now },
		}
		for _, tc := range []struct {
			name string
			args []string
			json bool
		}{
			{"human", []string{"--offline", "--timeout", "20s"}, false},
			{"json", []string{"--offline", "--timeout", "20s", "--json"}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var out, errOut bytes.Buffer
				app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
				code := app.cmdScanWithDeps(tc.args, globalFlags{}, deps)
				if code != 0 {
					t.Fatalf("scan exit code = %d, stderr: %s", code, errOut.String())
				}
				if tc.json {
					var brief SecurityBrief
					if err := json.Unmarshal(out.Bytes(), &brief); err != nil {
						t.Fatalf("decode scan json: %v\n%s", err, out.String())
					}
					if brief.Mode != "local" || !brief.Offline || brief.Hostname != "cli-smoke-host" {
						t.Fatalf("scan json brief = %+v", brief)
					}
					if brief.TopRisks == nil {
						t.Fatalf("scan json top_risks must be non-null array: %s", out.String())
					}
					return
				}
				human := out.String()
				for _, want := range []string{
					"Vulnfrog Security Brief:",
					"Posture:",
					"Checked",
					"Next: continuous monitoring + verified cases + MCP -> vulnfrog setup",
				} {
					if !strings.Contains(human, want) {
						t.Fatalf("human scan output missing %q:\n%s", want, human)
					}
				}
				if strings.ContainsRune(human, '\u2014') || strings.ContainsRune(human, '\u2013') {
					t.Fatalf("human scan output contains em/en dash:\n%s", human)
				}
			})
		}
	})
}

func scanTestLocalSSHFacts(ssh models.SSHConfig) models.SnapshotFacts {
	return models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname: "local-ssh-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
		},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true,
		}},
		SSH:      ssh,
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
		},
	}
}

func scanTestRunLocalBrief(t *testing.T, facts models.SnapshotFacts) SecurityBrief {
	t.Helper()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	deps := scanDeps{
		localOS: "linux",
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			return facts
		},
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
		osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
			t.Error("offline scan without bundle must not construct OSV client")
			return nil
		},
		now: func() time.Time { return now },
	}
	brief, err := runScan(context.Background(), scanOptions{
		Offline: true, Top: 0, Timeout: 20 * time.Second, TLSMinVer: tls.VersionTLS12,
	}, deps)
	if err != nil {
		t.Fatalf("runScan local offline: %v", err)
	}
	return brief
}

func scanTestLocalSSHFindings(t *testing.T, facts models.SnapshotFacts) []models.Finding {
	t.Helper()
	normalizeScanFacts(&facts)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	host := models.Host{
		ID: "scan-host", WorkspaceID: "scan", Hostname: facts.Host.Hostname, OS: facts.Host.OS, Status: models.HostStatusOnline,
	}
	snap := models.Snapshot{ID: "scan-snapshot", WorkspaceID: "scan", HostID: host.ID, CollectedAt: now, CreatedAt: now, Facts: facts}
	policy := models.DefaultPolicy("scan")
	policy.EnableOSV = false
	return analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, policy, nil).Findings
}

func scanTestHasFindingRule(findings []models.Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func TestCmdScanLocalNonLinuxGuidance(t *testing.T) {
	scanTestClearTLSEnv(t)
	cases := []struct {
		name, localOS, detected string
	}{
		{"darwin", "darwin", "darwin"},
		{"windows", "windows", "windows"},
	}
	if runtime.GOOS != "linux" {
		cases = append(cases, struct {
			name, localOS, detected string
		}{"default runtime os", "", runtime.GOOS})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
			deps := scanDeps{
				localOS: tc.localOS,
				collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
					t.Error("non-Linux local scan must not invoke local collector")
					return models.SnapshotFacts{}
				},
				collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
					t.Error("local scan must not invoke SSH collector")
					return models.SnapshotFacts{}, nil, nil
				},
			}
			for _, args := range [][]string{{"--offline"}, {"--offline", "--json"}} {
				out.Reset()
				errOut.Reset()
				code := app.cmdScanWithDeps(args, globalFlags{}, deps)
				if code != 2 {
					t.Fatalf("args %v exit code = %d, want 2; stderr=%q", args, code, errOut.String())
				}
				want := fmt.Sprintf("vulnfrog: local scan targets Linux servers (detected %s).\n"+
					"Scan a remote Linux host over SSH with zero install footprint:\n"+
					"  vulnfrog scan user@your-server\n", tc.detected)
				if errOut.String() != want {
					t.Fatalf("args %v stderr = %q, want %q", args, errOut.String(), want)
				}
				if out.Len() != 0 {
					t.Fatalf("args %v stdout = %q, want empty", args, out.String())
				}
			}
		})
	}
}

func TestCmdScanNonLinuxRemoteTarget(t *testing.T) {
	scanTestClearTLSEnv(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := scanTestLocalSSHFacts(models.SSHConfig{
		Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no",
	})
	facts.Host.Hostname = "remote-host"
	var out, errOut bytes.Buffer
	app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
	var gotOpts scanSSHOptions
	deps := scanDeps{
		localOS: "darwin",
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			t.Error("remote scan must not invoke local collector")
			return models.SnapshotFacts{}
		},
		collectSSH: func(_ context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
			gotOpts = opts
			return facts, nil, nil
		},
		osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
			t.Error("offline scan without bundle must not construct OSV client")
			return nil
		},
		now: func() time.Time { return now },
	}
	code := app.cmdScanWithDeps([]string{"ubuntu@remote-host", "--offline", "--timeout", "20s"}, globalFlags{}, deps)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", code, errOut.String())
	}
	if gotOpts.Target != "ubuntu@remote-host" || gotOpts.Port != 22 {
		t.Fatalf("scan ssh opts = %+v", gotOpts)
	}
	if !strings.Contains(out.String(), "Vulnfrog Security Brief:") {
		t.Fatalf("remote scan output missing brief header: %q", out.String())
	}
}

func TestCmdScanLinuxLocalSucceeds(t *testing.T) {
	scanTestClearTLSEnv(t)
	facts := scanTestLocalSSHFacts(models.SSHConfig{
		Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no",
	})
	var out, errOut bytes.Buffer
	app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
	localCalls := 0
	deps := scanDeps{
		localOS: "linux",
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			localCalls++
			return facts
		},
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
		osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
			t.Error("offline scan without bundle must not construct OSV client")
			return nil
		},
		now: func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) },
	}
	code := app.cmdScanWithDeps([]string{"--offline", "--timeout", "20s"}, globalFlags{}, deps)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0; stderr=%q", code, errOut.String())
	}
	if localCalls != 1 {
		t.Fatalf("collectLocal calls = %d, want 1", localCalls)
	}
	if !strings.Contains(out.String(), "Vulnfrog Security Brief:") {
		t.Fatalf("local scan output missing brief header: %q", out.String())
	}
}

func TestNormalizeScanFactsUnprivilegedSSHDefaults(t *testing.T) {
	const incomplete = "sshd -T unavailable"
	t.Run("synthesized defaults cleared and report downgraded", func(t *testing.T) {
		sshCfg := models.SSHConfig{
			Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "yes",
			PubkeyAuthentication: "yes", PermitEmptyPasswords: "no", X11Forwarding: "yes",
			ExplicitDirectives: []string{"port"},
		}
		facts := scanTestLocalSSHFacts(sshCfg)
		normalizeScanFacts(&facts)
		if facts.SSH.PermitRootLogin != "" || facts.SSH.PasswordAuthentication != "" ||
			facts.SSH.PubkeyAuthentication != "" || facts.SSH.PermitEmptyPasswords != "" || facts.SSH.X11Forwarding != "" {
			t.Fatalf("synthesized ssh policies not cleared: %+v", facts.SSH)
		}
		rep := facts.CollectorReports["ssh"]
		if rep.Status != models.CollectorStatusPartial || rep.Authoritative || !strings.Contains(rep.Error, incomplete) {
			t.Fatalf("ssh collector report = %+v, want partial non-authoritative with incomplete error", rep)
		}
		findings := scanTestLocalSSHFindings(t, scanTestLocalSSHFacts(sshCfg))
		if scanTestHasFindingRule(findings, analyzer.RuleSSHPasswordAuth) {
			t.Fatalf("synthesized password authentication emitted ssh-password-auth finding: %+v", findings)
		}
		brief := scanTestRunLocalBrief(t, scanTestLocalSSHFacts(sshCfg))
		for _, risk := range brief.TopRisks {
			if risk.RuleID == analyzer.RuleSSHPasswordAuth {
				t.Fatalf("local brief emitted false ssh-password-auth risk: %+v", risk)
			}
		}
		if !strings.Contains(strings.Join(brief.Notes, "\n"), incomplete) {
			t.Fatalf("local brief notes = %v, want %q", brief.Notes, incomplete)
		}
	})

	t.Run("explicit password authentication preserved", func(t *testing.T) {
		sshCfg := models.SSHConfig{
			Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "yes",
			PubkeyAuthentication: "yes", PermitEmptyPasswords: "no", X11Forwarding: "no",
			ExplicitDirectives: []string{"PasswordAuthentication"},
		}
		facts := scanTestLocalSSHFacts(sshCfg)
		normalizeScanFacts(&facts)
		if facts.SSH.PasswordAuthentication != "yes" {
			t.Fatalf("explicit PasswordAuthentication = %q, want yes", facts.SSH.PasswordAuthentication)
		}
		if facts.SSH.PermitRootLogin != "" || facts.SSH.PubkeyAuthentication != "" ||
			facts.SSH.PermitEmptyPasswords != "" || facts.SSH.X11Forwarding != "" {
			t.Fatalf("non-explicit ssh policies not cleared: %+v", facts.SSH)
		}
		rep := facts.CollectorReports["ssh"]
		if rep.Status != models.CollectorStatusPartial || rep.Authoritative || !strings.Contains(rep.Error, incomplete) {
			t.Fatalf("ssh collector report = %+v, want partial non-authoritative with incomplete error", rep)
		}
		findings := scanTestLocalSSHFindings(t, scanTestLocalSSHFacts(sshCfg))
		if !scanTestHasFindingRule(findings, analyzer.RuleSSHPasswordAuth) {
			t.Fatalf("explicit password authentication did not emit ssh-password-auth finding: %+v", findings)
		}
	})

	allPolicyDirectives := []string{"permitrootlogin", "passwordauthentication", "pubkeyauthentication", "permitemptypasswords", "x11forwarding"}
	for _, tc := range []struct {
		name string
		ssh  models.SSHConfig
	}{
		{"unreadable includes clear all policies", models.SSHConfig{
			Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "yes",
			PubkeyAuthentication: "yes", PermitEmptyPasswords: "no", X11Forwarding: "yes",
			ExplicitDirectives: allPolicyDirectives, UnreadableIncludes: []string{"/etc/ssh/sshd_config.d/00-extra.conf"},
		}},
		{"match blocks clear all policies", models.SSHConfig{
			Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "yes",
			PubkeyAuthentication: "yes", PermitEmptyPasswords: "no", X11Forwarding: "yes",
			ExplicitDirectives: allPolicyDirectives, HasMatchBlocks: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := scanTestLocalSSHFacts(tc.ssh)
			normalizeScanFacts(&facts)
			if facts.SSH.PermitRootLogin != "" || facts.SSH.PasswordAuthentication != "" ||
				facts.SSH.PubkeyAuthentication != "" || facts.SSH.PermitEmptyPasswords != "" || facts.SSH.X11Forwarding != "" {
				t.Fatalf("ssh policies not cleared: %+v", facts.SSH)
			}
			rep := facts.CollectorReports["ssh"]
			if rep.Status != models.CollectorStatusPartial || rep.Authoritative || !strings.Contains(rep.Error, incomplete) {
				t.Fatalf("ssh collector report = %+v, want partial non-authoritative with incomplete error", rep)
			}
			findings := scanTestLocalSSHFindings(t, scanTestLocalSSHFacts(tc.ssh))
			if scanTestHasFindingRule(findings, analyzer.RuleSSHPasswordAuth) {
				t.Fatalf("cleared ssh config emitted ssh-password-auth finding: %+v", findings)
			}
		})
	}

	t.Run("missing and partial ssh collector reports downgraded", func(t *testing.T) {
		sshCfg := models.SSHConfig{Present: true, Port: 22, PasswordAuthentication: "yes"}
		missing := scanTestLocalSSHFacts(sshCfg)
		delete(missing.CollectorReports, "ssh")
		normalizeScanFacts(&missing)
		rep, ok := missing.CollectorReports["ssh"]
		if !ok || rep.Status != models.CollectorStatusPartial || rep.Authoritative || !strings.Contains(rep.Error, incomplete) {
			t.Fatalf("missing ssh report normalized to %+v (ok=%v)", rep, ok)
		}
		partial := scanTestLocalSSHFacts(sshCfg)
		partial.CollectorReports["ssh"] = models.CollectorReport{Status: models.CollectorStatusPartial, Authoritative: true, Error: "custom partial"}
		normalizeScanFacts(&partial)
		rep = partial.CollectorReports["ssh"]
		if rep.Status != models.CollectorStatusPartial || rep.Authoritative || rep.Error != "custom partial" {
			t.Fatalf("partial ssh report normalized to %+v", rep)
		}
		nonCanonical := scanTestLocalSSHFacts(sshCfg)
		nonCanonical.CollectorReports["ssh"] = models.CollectorReport{Status: " COMPLETE ", Authoritative: true, Truncated: true}
		normalizeScanFacts(&nonCanonical)
		rep = nonCanonical.CollectorReports["ssh"]
		if rep.Status != models.CollectorStatusPartial || rep.Authoritative || !rep.Truncated || !strings.Contains(rep.Error, incomplete) {
			t.Fatalf("noncanonical complete ssh report normalized to %+v", rep)
		}
		emptyAuth := scanTestLocalSSHFacts(sshCfg)
		emptyAuth.CollectorReports["ssh"] = models.CollectorReport{Status: "", Authoritative: true}
		normalizeScanFacts(&emptyAuth)
		rep = emptyAuth.CollectorReports["ssh"]
		if rep.Status != models.CollectorStatusPartial || rep.Authoritative || !strings.Contains(rep.Error, incomplete) {
			t.Fatalf("empty authoritative ssh report normalized to %+v", rep)
		}
	})
}

const scanTestBundleJSON = `{
  "generated_at": "2026-01-01T00:00:00Z",
  "advisories": [{
    "id": "CVE-2026-4242",
    "aliases": ["CVE-2026-4242"],
    "summary": "OpenSSL test vulnerability",
    "severity": "critical",
    "fixed_versions": ["3.0.2-0ubuntu1.1"],
    "affected_packages": [{
      "name": "openssl",
      "ecosystem": "Ubuntu:24.04",
      "introduced": "0",
      "fixed": "3.0.2-0ubuntu1.1"
    }],
    "source": "osv"
  }],
  "kev_cves": {},
  "epss_scores": {}
}`

type scanTestTarEntry struct {
	Name string
	Data []byte
	Size int64
}

func scanTestWriteTarGzEntries(t *testing.T, path string, entries []scanTestTarEntry) {
	t.Helper()
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create tar.gz bundle: %v", err)
	}
	gz := gzip.NewWriter(file)
	tw := tar.NewWriter(gz)
	zero := make([]byte, 1<<20)
	for _, entry := range entries {
		size := entry.Size
		if entry.Data != nil {
			size = int64(len(entry.Data))
		}
		if err := tw.WriteHeader(&tar.Header{Name: entry.Name, Mode: 0o600, Size: size}); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if entry.Data != nil {
			if _, err := tw.Write(entry.Data); err != nil {
				t.Fatalf("tar body: %v", err)
			}
			continue
		}
		for remaining := size; remaining > 0; {
			n := min(int64(len(zero)), remaining)
			if _, err := tw.Write(zero[:n]); err != nil {
				t.Fatalf("tar padding body: %v", err)
			}
			remaining -= n
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close bundle file: %v", err)
	}
}

func scanTestWriteTarGzBundle(t *testing.T, path, content string) {
	t.Helper()
	scanTestWriteTarGzEntries(t, path, []scanTestTarEntry{{
		Name: "advisories/bundle.json", Data: []byte(content),
	}})
}

func TestLoadScanBundleRejectsUnsafeArchives(t *testing.T) {
	dir := t.TempDir()

	t.Run("path traversal", func(t *testing.T) {
		path := filepath.Join(dir, "traversal.tar.gz")
		scanTestWriteTarGzEntries(t, path, []scanTestTarEntry{{
			Name: "../evil.json", Data: []byte(scanTestBundleJSON),
		}})
		if _, err := loadScanBundle(context.Background(), path); err == nil {
			t.Fatal("loadScanBundle accepted archive entry with path traversal")
		}
	})

	t.Run("corrupt gzip trailer", func(t *testing.T) {
		path := filepath.Join(dir, "corrupt-trailer.tar.gz")
		scanTestWriteTarGzBundle(t, path, scanTestBundleJSON)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read bundle archive: %v", err)
		}
		if len(raw) < 8 {
			t.Fatalf("bundle archive too short: %d bytes", len(raw))
		}
		raw[len(raw)-1] ^= 0xff
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatalf("write corrupt bundle archive: %v", err)
		}
		if _, err := loadScanBundle(context.Background(), path); err == nil {
			t.Fatal("loadScanBundle accepted archive with corrupted gzip trailer")
		}
	})

	t.Run("cumulative decompression limit", func(t *testing.T) {
		path := filepath.Join(dir, "oversized.tar.gz")
		half := int64(maxBundleBytes/2) + (1 << 20)
		scanTestWriteTarGzEntries(t, path, []scanTestTarEntry{
			{Name: "padding/one.bin", Size: half},
			{Name: "padding/two.bin", Size: half},
			{Name: "advisories/bundle.json", Data: []byte(scanTestBundleJSON)},
		})
		if _, err := loadScanBundle(context.Background(), path); err == nil {
			t.Fatal("loadScanBundle accepted archive exceeding cumulative decompression limit")
		}
	})
}

func scanTestRiskText(risk BriefRisk) string {
	return strings.Join([]string{
		risk.Title, risk.Summary, risk.Evidence, risk.Remediation, risk.RuleID, risk.Service, strings.Join(risk.CVEIDs, " "),
	}, "\n")
}

func TestRunScanOfflineBundleJSONAndTarGz(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(jsonPath, []byte(scanTestBundleJSON), 0o600); err != nil {
		t.Fatalf("write json bundle: %v", err)
	}
	tarPath := filepath.Join(dir, "bundle.tar.gz")
	scanTestWriteTarGzBundle(t, tarPath, scanTestBundleJSON)

	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "network access forbidden in offline bundle scan", http.StatusInternalServerError)
	}))
	defer server.Close()

	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname: "bundle-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
		},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 443, Process: "nginx", Public: true,
		}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		Packages: []models.PackageInfo{{
			Name: "openssl", Version: "3.0.2-0ubuntu1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}

	for _, tc := range []struct {
		name string
		path string
	}{
		{"json", jsonPath},
		{"tar.gz", tarPath},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			factoryCalls := 0
			deps := scanDeps{
				collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
					return facts
				},
				collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
					t.Error("local scan must not invoke SSH collector")
					return models.SnapshotFacts{}, nil, nil
				},
				osvFactory: func(tlsMinVer uint16, bundle *analyzer.OfflineBundle, airgap bool, _ time.Duration) analyzer.OSVQuerier {
					factoryCalls++
					if bundle == nil {
						t.Error("offline bundle scan passed nil bundle to osvFactory")
					}
					if !airgap {
						t.Error("offline bundle scan must construct OSV client in airgap mode")
					}
					if tlsMinVer != tls.VersionTLS12 {
						t.Errorf("tlsMinVer = %d, want TLS 1.2", tlsMinVer)
					}
					client := analyzer.NewOSVClientWithTLS(server.URL, server.Client(), tlsMinVer)
					client.SetOfflineBundle(bundle, airgap)
					return client
				},
				now: func() time.Time { return now },
			}
			brief, err := runScan(context.Background(), scanOptions{
				Offline: true, BundlePath: tc.path, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
			}, deps)
			if err != nil {
				t.Fatalf("runScan offline bundle: %v", err)
			}
			if factoryCalls != 1 {
				t.Fatalf("osvFactory calls = %d, want 1", factoryCalls)
			}
			if hits.Load() != 0 {
				t.Fatalf("offline bundle scan made %d network calls", hits.Load())
			}
			if brief.Advisories != "bundle" || !brief.Offline || brief.Mode != "local" {
				t.Fatalf("brief advisory metadata = advisories=%q offline=%v mode=%q", brief.Advisories, brief.Offline, brief.Mode)
			}
			if brief.Checks.Packages != 1 || brief.Checks.ReachableRisk == 0 {
				t.Fatalf("brief checks = %+v", brief.Checks)
			}
			foundCVE := false
			for _, risk := range brief.TopRisks {
				if strings.Contains(scanTestRiskText(risk), "CVE-2026-4242") {
					foundCVE = true
				}
			}
			if !foundCVE {
				t.Fatalf("offline bundle scan did not surface CVE-2026-4242 in risks: %+v", brief.TopRisks)
			}
		})
	}
}

type scanTestTimeoutOSV struct {
	calls atomic.Int32
}

func (f *scanTestTimeoutOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	f.calls.Add(1)
	return nil, context.DeadlineExceeded
}

func TestRunScanOSVTimeoutGracefulDegradation(t *testing.T) {
	fake := &scanTestTimeoutOSV{}
	factoryCalled := false
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "degraded-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true,
		}},
		SSH:      models.SSHConfig{Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		Packages: []models.PackageInfo{{
			Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}
	deps := scanDeps{
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			return facts
		},
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
		osvFactory: func(_ uint16, bundle *analyzer.OfflineBundle, airgap bool, _ time.Duration) analyzer.OSVQuerier {
			factoryCalled = true
			if bundle != nil || airgap {
				t.Errorf("online scan factory got bundle=%v airgap=%v, want nil/false", bundle, airgap)
			}
			return fake
		},
		now: func() time.Time { return now },
	}
	brief, err := runScan(context.Background(), scanOptions{
		Offline: false, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
	}, deps)
	if err != nil {
		t.Fatalf("runScan with failing OSV = %v, want graceful degradation", err)
	}
	if !factoryCalled || fake.calls.Load() == 0 {
		t.Fatalf("expected OSV factory and QueryBatch call, factoryCalled=%v calls=%d", factoryCalled, fake.calls.Load())
	}
	if brief.Advisories != "offline/unavailable" {
		t.Fatalf("advisories = %q, want offline/unavailable", brief.Advisories)
	}
	noteFound := false
	for _, note := range brief.Notes {
		if strings.Contains(strings.ToLower(note), "offline/unavailable") {
			noteFound = true
		}
	}
	if !noteFound {
		t.Fatalf("notes = %v, want offline/unavailable note", brief.Notes)
	}
	postureFound := false
	for _, risk := range brief.TopRisks {
		text := strings.ToLower(scanTestRiskText(risk))
		if (strings.Contains(text, "ssh") || strings.Contains(text, "root")) &&
			models.SeverityRank(risk.Severity) >= models.SeverityRank(models.SeverityHigh) {
			postureFound = true
		}
	}
	if !postureFound {
		t.Fatalf("expected high/critical SSH posture findings despite OSV failure, got %+v", brief.TopRisks)
	}
}

func TestRunScanOfflineBundleFailureReportsIncomplete(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "bundle.json")
	if err := os.WriteFile(jsonPath, []byte(scanTestBundleJSON), 0o600); err != nil {
		t.Fatalf("write json bundle: %v", err)
	}
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname: "bundle-fail-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
		},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true,
		}},
		SSH:      models.SSHConfig{Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		Packages: []models.PackageInfo{{
			Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}
	fake := &scanTestTimeoutOSV{}
	deps := scanDeps{
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			return facts
		},
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
		osvFactory: func(_ uint16, bundle *analyzer.OfflineBundle, airgap bool, _ time.Duration) analyzer.OSVQuerier {
			if bundle == nil {
				t.Error("offline bundle scan passed nil bundle to osvFactory")
			}
			if !airgap {
				t.Error("offline bundle scan must construct OSV client in airgap mode")
			}
			return fake
		},
		now: func() time.Time { return now },
	}
	brief, err := runScan(context.Background(), scanOptions{
		Offline: true, BundlePath: jsonPath, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
	}, deps)
	if err != nil {
		t.Fatalf("runScan offline bundle with OSV failure: %v", err)
	}
	if fake.calls.Load() == 0 {
		t.Fatal("expected OSV bundle query attempt")
	}
	if brief.Advisories != "bundle (incomplete)" {
		t.Fatalf("advisories = %q, want bundle (incomplete)", brief.Advisories)
	}
	noteFound := false
	for _, note := range brief.Notes {
		lower := strings.ToLower(note)
		if strings.Contains(lower, "incomplete") || strings.Contains(lower, "bundle") || strings.Contains(lower, "osv") {
			noteFound = true
		}
	}
	if !noteFound {
		t.Fatalf("notes = %v, want incomplete bundle advisory note", brief.Notes)
	}
	postureFound := false
	for _, risk := range brief.TopRisks {
		text := strings.ToLower(scanTestRiskText(risk))
		if (strings.Contains(text, "ssh") || strings.Contains(text, "root") || strings.Contains(text, "firewall")) &&
			models.SeverityRank(risk.Severity) >= models.SeverityRank(models.SeverityHigh) {
			postureFound = true
		}
	}
	if !postureFound {
		t.Fatalf("expected posture findings despite offline bundle failure, got %+v", brief.TopRisks)
	}
}

func scanTestFinding(id, rule string, category models.FindingCategory, severity models.Severity, title string) models.Finding {
	return models.Finding{
		ID: id, Fingerprint: id, RuleID: rule, Category: category, Severity: severity,
		Status: models.FindingStatusOpen, Title: title, Description: title + " description",
		Remediation: "Fix " + rule, Evidence: map[string]any{}, Service: "demo",
	}
}

func TestSecurityBriefSignalVsNoiseRankingAndSanitization(t *testing.T) {
	facts := models.SnapshotFacts{
		Host:      models.HostMetadata{Hostname: "rank-host"},
		Packages:  make([]models.PackageInfo, 10),
		Ports:     make([]models.ListeningSocket, 2),
		Docker:    models.DockerPosture{Containers: make([]models.DockerContainer, 1)},
		SSH:       models.SSHConfig{Present: true, Port: 22},
		Firewall:  models.FirewallPosture{Backend: "ufw", Active: true},
		Processes: make([]models.ProcessInfo, 3),
	}
	coveredRoot := scanTestFinding("f-ssh-root", "ssh-root-login", models.CategorySSH, models.SeverityCritical, "SSH permits root login")
	coveredPassword := scanTestFinding("f-ssh-password", "ssh-password-auth", models.CategorySSH, models.SeverityMedium, "SSH password authentication is enabled")
	standalone := scanTestFinding("f-standalone", "docker-privileged", models.CategoryDocker, models.SeverityHigh, "Privileged container running")
	low := scanTestFinding("f-low", "exp-low", models.CategoryExposure, models.SeverityLow, "Low severity noise")
	info := scanTestFinding("f-info", "tls-info", models.CategoryTLS, models.SeverityInfo, "Info noise")
	findings := []models.Finding{coveredRoot, coveredPassword, standalone, low, info}

	input := SecurityBriefInput{
		Hostname: "rank-host",
		Mode:     "local",
		Facts:    facts,
		Analysis: analyzer.AnalysisResult{
			Findings:      findings,
			FindingCounts: analyzer.CountOpenFindings(findings),
			PostureScore:  42,
		},
		Explanation: models.HostRiskExplanation{
			Hostname: "rank-host",
			AttackPaths: []models.AttackPath{
				{
					Severity: models.SeverityCritical, Score: 95, Title: "Internet-exposed SSH misconfiguration",
					Summary: "web is exposed via sshd/22", BlastRadius: "Remote entry via ssh",
					FindingIDs: []string{coveredRoot.ID, coveredPassword.ID}, Remediation: []string{"Disable root login and password auth"},
				},
				{
					Severity: models.SeverityHigh, Score: 80, Title: "Internet-exposed sensitive service redis",
					Summary: "web is exposed via redis/6379", BlastRadius: "Remote entry via redis",
					Remediation: []string{"Restrict port 6379"},
				},
			},
		},
		TopN: 0,
	}
	brief := BuildSecurityBrief(input)
	if brief.TotalRisks != 3 || len(brief.TopRisks) != 3 {
		t.Fatalf("total/top risks = %d/%d, want 3/3", brief.TotalRisks, len(brief.TopRisks))
	}
	if brief.TopRisks[0].Kind != "attack_path" || brief.TopRisks[1].Kind != "attack_path" || brief.TopRisks[2].Kind != "finding" {
		t.Fatalf("risk ranking = %+v, want attack paths ahead of standalone finding", brief.TopRisks)
	}
	if brief.TopRisks[2].FindingID != standalone.ID || brief.TopRisks[2].RuleID != standalone.RuleID {
		t.Fatalf("standalone finding risk = %+v", brief.TopRisks[2])
	}
	for _, risk := range brief.TopRisks {
		if risk.FindingID == coveredRoot.ID || risk.FindingID == coveredPassword.ID || risk.RuleID == low.RuleID || risk.RuleID == info.RuleID {
			t.Fatalf("covered or low-signal finding leaked into risks: %+v", risk)
		}
	}
	if brief.Checks.CheckedItems != 15 || brief.Checks.ReachableRisk != 2 || brief.Checks.FilteredFindings != 2 {
		t.Fatalf("checks = %+v, want checked=15 reachable=2 filtered_findings=2", brief.Checks)
	}
	if brief.Checks.FilteredFindings == brief.Checks.CheckedItems-brief.Checks.ReachableRisk {
		t.Fatalf("filtered findings derived from checked items: %+v", brief.Checks)
	}
	if brief.Checks.AttackPaths != 2 || brief.Checks.TotalFindings != 5 {
		t.Fatalf("checks attack paths/findings = %d/%d, want 2/5", brief.Checks.AttackPaths, brief.Checks.TotalFindings)
	}
	if brief.RiskLevel != models.SeverityCritical || brief.PostureScore != 42 {
		t.Fatalf("risk level/posture = %s/%d", brief.RiskLevel, brief.PostureScore)
	}

	topTwoInput := input
	topTwoInput.TopN = 2
	topTwo := BuildSecurityBrief(topTwoInput)
	if len(topTwo.TopRisks) != 2 || topTwo.TotalRisks != 3 {
		t.Fatalf("top 2 brief = %d shown / %d total, want 2/3", len(topTwo.TopRisks), topTwo.TotalRisks)
	}
	var topTwoOut bytes.Buffer
	RenderSecurityBrief(&topTwoOut, topTwo, false)
	if !strings.Contains(topTwoOut.String(), "Top Risks (showing 2 of 3):") {
		t.Fatalf("top 2 render missing showing count:\n%s", topTwoOut.String())
	}

	cleanFacts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "clean-host"},
		Packages: make([]models.PackageInfo, 5),
		Ports:    make([]models.ListeningSocket, 1),
	}
	clean := BuildSecurityBrief(SecurityBriefInput{Hostname: "clean-host", Mode: "local", Facts: cleanFacts})
	if clean.TopRisks == nil || len(clean.TopRisks) != 0 {
		t.Fatalf("clean brief top risks = %#v, want empty non-nil", clean.TopRisks)
	}
	var cleanOut bytes.Buffer
	RenderSecurityBrief(&cleanOut, clean, false)
	if !strings.Contains(cleanOut.String(), "0 critical/high risks found") {
		t.Fatalf("clean render missing signal summary:\n%s", cleanOut.String())
	}

	sshBrief := BuildSecurityBrief(SecurityBriefInput{Hostname: "user@host", Target: "user@host", Mode: "ssh", Facts: cleanFacts})
	var sshOut bytes.Buffer
	RenderSecurityBrief(&sshOut, sshBrief, false)
	wantNext := "Next: continuous monitoring on user@host -> vulnfrog enroll ssh user@host (for unenrolled hosts, or deploy a hub: vulnfrog setup --deploy user@host --install-agent --base-url https://<domain>)"
	if !strings.Contains(sshOut.String(), wantNext) {
		t.Fatalf("ssh render missing next step:\n%s", sshOut.String())
	}
	for _, want := range []string{"vulnfrog enroll ssh user@host", "vulnfrog setup --deploy user@host --install-agent"} {
		if !strings.Contains(sshOut.String(), want) {
			t.Fatalf("ssh render missing %q:\n%s", want, sshOut.String())
		}
	}

	poisonHostname := "safehost\x1b]0;pwned title\x07\x1b[2J"
	poisonTitle := "SSH \x1b]52;c;c2VjcmV0\x07root \x1b[2Jlogin"
	poisonFinding := scanTestFinding("f-poison", "ssh-root-login", models.CategorySSH, models.SeverityHigh, poisonTitle)
	poisonFacts := models.SnapshotFacts{Host: models.HostMetadata{Hostname: poisonHostname}, Ports: make([]models.ListeningSocket, 1)}
	poisonBrief := BuildSecurityBrief(SecurityBriefInput{
		Facts: poisonFacts,
		Analysis: analyzer.AnalysisResult{
			Findings:      []models.Finding{poisonFinding},
			FindingCounts: analyzer.CountOpenFindings([]models.Finding{poisonFinding}),
		},
	})
	var poisonOut bytes.Buffer
	RenderSecurityBrief(&poisonOut, poisonBrief, false)
	rendered := poisonOut.String()
	if strings.ContainsAny(rendered, "\x1b\x07") || strings.Contains(rendered, "\x1b]") || strings.Contains(rendered, "\x1b[2J") {
		t.Fatalf("renderer leaked terminal escape sequence: %q", rendered)
	}
	for _, leaked := range []string{"pwned title", "c2VjcmV0"} {
		if strings.Contains(rendered, leaked) {
			t.Fatalf("renderer leaked OSC payload %q: %q", leaked, rendered)
		}
	}
	for _, want := range []string{"safehost", "SSH", "root", "login"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("renderer strip removed visible text %q: %q", want, rendered)
		}
	}
}

func TestSecurityBriefHonestCounts(t *testing.T) {
	t.Run("low and info findings counted as filtered", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "filtered-host"},
			Packages: make([]models.PackageInfo, 2),
			Ports:    make([]models.ListeningSocket, 1),
			CollectorReports: map[string]models.CollectorReport{
				"ssh":      {Status: models.CollectorStatusUnavailable},
				"firewall": {Status: models.CollectorStatusUnavailable},
			},
		}
		low := scanTestFinding("f-low", "exp-low", models.CategoryExposure, models.SeverityLow, "Low severity noise")
		info := scanTestFinding("f-info", "tls-info", models.CategoryTLS, models.SeverityInfo, "Info noise")
		findings := []models.Finding{low, info}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "filtered-host",
			Mode:     "local",
			Facts:    facts,
			Analysis: analyzer.AnalysisResult{
				Findings:      findings,
				FindingCounts: analyzer.CountOpenFindings(findings),
			},
		})
		if brief.Checks.FilteredFindings != 2 {
			t.Fatalf("filtered findings = %d, want 2", brief.Checks.FilteredFindings)
		}
		if brief.Checks.ReachableRisk != 0 || brief.Checks.TotalFindings != 2 {
			t.Fatalf("checks = %+v, want zero reachable risks and two total findings", brief.Checks)
		}
		if brief.Checks.CheckedItems != 3 {
			t.Fatalf("checked items = %d, want 3", brief.Checks.CheckedItems)
		}
		if brief.Checks.FilteredFindings == brief.Checks.CheckedItems-brief.Checks.ReachableRisk {
			t.Fatalf("filtered findings derived from checked items: %+v", brief.Checks)
		}
	})

	t.Run("unexposed background cve excluded from reachable risks", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "cve-host"},
			Packages: make([]models.PackageInfo, 1),
		}
		unexposed := scanTestFinding("f-bg", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "Background CVE")
		unexposed.CVEIDs = []string{"CVE-2026-1001"}
		unexposed.Evidence = map[string]any{"package": "openssl", "exposed": false}
		unreachable := scanTestFinding("f-bg-reach", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "Reachability filtered CVE")
		unreachable.CVEIDs = []string{"CVE-2026-1002"}
		unreachable.Evidence = map[string]any{"package": "libssl3", "exposed": false}
		unreachable.Reachability = &models.ReachabilityDecision{
			State: models.NotObserved, Coverage: models.ReachabilityCoverageComplete, VerdictVersion: models.ReachabilityVerdictVersion,
		}
		exposed := scanTestFinding("f-exposed", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "Exposed CVE")
		exposed.CVEIDs = []string{"CVE-2026-1003"}
		exposed.Evidence = map[string]any{"package": "curl", "exposed": true}
		exposed.Reachability = &models.ReachabilityDecision{
			State: models.Reachable, HighestStage: models.ReachabilityStageExposed,
			Coverage: models.ReachabilityCoverageComplete, VerdictVersion: models.ReachabilityVerdictVersion,
		}
		findings := []models.Finding{unexposed, unreachable, exposed}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "cve-host",
			Mode:     "local",
			Facts:    facts,
			Analysis: analyzer.AnalysisResult{
				Findings:      findings,
				FindingCounts: analyzer.CountOpenFindings(findings),
			},
			Explanation: models.HostRiskExplanation{
				Hostname: "cve-host",
				AttackPaths: []models.AttackPath{{
					Severity: models.SeverityCritical, Score: 95, Title: "Internet-exposed SSH misconfiguration",
					Summary: "ssh exposed", Remediation: []string{"Disable password auth"},
				}},
			},
		})
		if brief.Checks.ReachableRisk != 2 {
			t.Fatalf("reachable risks = %d, want 2 (attack path plus exposed cve): %+v", brief.Checks.ReachableRisk, brief.Checks)
		}
		foundExposed := false
		for _, risk := range brief.TopRisks {
			if risk.FindingID == exposed.ID {
				foundExposed = true
			}
		}
		if !foundExposed {
			t.Fatalf("exposed cve missing from risks: %+v", brief.TopRisks)
		}
	})

	t.Run("unavailable collectors are not checked", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "unavailable-host"},
			Packages: make([]models.PackageInfo, 2),
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", Port: 22, Process: "sshd", Public: true,
			}},
			SSH:      models.SSHConfig{Present: true, Port: 22},
			Firewall: models.FirewallPosture{Backend: "none"},
			CollectorReports: map[string]models.CollectorReport{
				"ssh":      {Status: models.CollectorStatusUnavailable, Authoritative: false},
				"firewall": {Status: models.CollectorStatusUnavailable, Authoritative: false},
			},
		}
		brief := BuildSecurityBrief(SecurityBriefInput{Hostname: "unavailable-host", Mode: "local", Facts: facts})
		if brief.Checks.SSHChecked || brief.Checks.FirewallCheck {
			t.Fatalf("unavailable collectors marked checked: %+v", brief.Checks)
		}
		if brief.Checks.CheckedItems != 3 {
			t.Fatalf("checked items = %d, want 3", brief.Checks.CheckedItems)
		}
	})
}

func TestParseScanSSHFirewallPrecedenceAndFirewalldPolicy(t *testing.T) {
	t.Run("active nftables beats inactive ufw", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=nft-host",
			"===VF_SECTION:FW_UFW===",
			"Status: inactive",
			"===VF_SECTION:FW_NFT===",
			"table inet filter {",
			"  chain input {",
			"    type filter hook input priority 0; policy drop;",
			"  }",
			"}",
		}, "\n")
		facts, _, err := parseRemoteScanOutput([]byte(raw), "ubuntu@nft-host")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if facts.Firewall.Backend != "nftables" || !facts.Firewall.Active || facts.Firewall.DefaultInbound != "deny" {
			t.Fatalf("firewall = %+v, want active nftables with deny inbound", facts.Firewall)
		}
		if rep := facts.CollectorReports["firewall"]; rep.Status != models.CollectorStatusComplete {
			t.Fatalf("firewall collector report = %+v, want complete", rep)
		}
	})

	t.Run("firewalld running policy unknown", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=firewalld-host",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))`,
			`tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=202,fd=6))`,
			"===VF_SECTION:FW_FIREWALLD===",
			"running",
		}, "\n")
		facts, warnings, err := parseRemoteScanOutput([]byte(raw), "ubuntu@firewalld-host")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if facts.Firewall.Backend != "firewalld" || facts.Firewall.Active || facts.Firewall.DefaultInbound != "unknown" {
			t.Fatalf("firewall = %+v, want indeterminate firewalld with unknown inbound", facts.Firewall)
		}
		report, ok := facts.CollectorReports["firewall"]
		if !ok || report.Status != models.CollectorStatusPartial || report.Authoritative || report.Truncated {
			t.Fatalf("firewall collector report = %+v (ok=%v), want partial non-authoritative non-truncated", report, ok)
		}
		warningFound := false
		for _, warning := range warnings {
			if warning == "firewalld running; inbound rules not inspected" {
				warningFound = true
			}
		}
		if !warningFound {
			t.Fatalf("warnings = %v, want indeterminate firewalld warning", warnings)
		}

		policy := models.DefaultPolicy("scan")
		policy.EnableOSV = false
		host := models.Host{ID: "scan-host", WorkspaceID: "scan", Hostname: "firewalld-host", Status: models.HostStatusOnline}
		snap := models.Snapshot{ID: "scan-snapshot", WorkspaceID: "scan", HostID: host.ID, Facts: facts}
		result := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, policy, nil)
		for _, finding := range result.Findings {
			if finding.RuleID == analyzer.RuleFirewallInactive {
				t.Fatalf("indeterminate firewalld produced false-positive %s finding", finding.RuleID)
			}
		}
		redisStatus := ""
		for _, entry := range result.AttackSurface {
			if entry.Port == 6379 {
				redisStatus = entry.FirewallStatus
			}
		}
		if redisStatus != analyzer.FirewallStatusExposed {
			t.Fatalf("redis port firewall status = %q, want %q", redisStatus, analyzer.FirewallStatusExposed)
		}
	})
}

func TestParseScanSSHFallbackMissingSSHConfigDoesNotInventFindings(t *testing.T) {
	raw := strings.Join([]string{
		"===VF_FALLBACK===",
		"===VF_SECTION:HOST===",
		"os=Linux",
		"kernel=6.8.0-45-generic",
		"arch=x86_64",
		"hostname=missing-sshd-host",
		"===VF_SECTION:PORTS===",
		`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))`,
		"===VF_SECTION:SSHD_T===",
		"===VF_SECTION:SSHD_CONFIG===",
		"===VF_SECTION:FW_UFW===",
		"Status: active",
		"Default: deny (incoming), allow (outgoing), disabled (routed)",
	}, "\n")
	facts, _, err := parseRemoteScanOutput([]byte(raw), "ubuntu@missing-sshd-host")
	if err != nil {
		t.Fatalf("parseRemoteScanOutput: %v", err)
	}
	if facts.SSH.Present || facts.SSH.PasswordAuthentication != "" || facts.SSH.PermitRootLogin != "" {
		t.Fatalf("ssh = %+v, want absent config without invented defaults", facts.SSH)
	}
	if report := facts.CollectorReports["ssh"]; report.Status != models.CollectorStatusUnavailable || report.Authoritative {
		t.Fatalf("ssh collector report = %+v, want unavailable non-authoritative", report)
	}
	policy := models.DefaultPolicy("scan")
	policy.EnableOSV = false
	host := models.Host{ID: "scan-host", WorkspaceID: "scan", Hostname: "missing-sshd-host", Status: models.HostStatusOnline}
	snap := models.Snapshot{ID: "scan-snapshot", WorkspaceID: "scan", HostID: host.ID, Facts: facts}
	result := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, policy, nil)
	for _, finding := range result.Findings {
		if finding.RuleID == analyzer.RuleSSHPasswordAuth || finding.RuleID == analyzer.RuleSSHRootLogin {
			t.Fatalf("missing ssh config invented finding %s: %+v", finding.RuleID, finding)
		}
	}
}

func TestParseScanSSHFallbackProcessTruncationMarksPartial(t *testing.T) {
	var b strings.Builder
	b.WriteString("===VF_FALLBACK===\n")
	b.WriteString("===VF_SECTION:HOST===\n")
	b.WriteString("os=Linux\nhostname=proc-trunc-host\n")
	b.WriteString("===VF_SECTION:PROCS===\n")
	for i := 0; i < maxScanSSHProcesses+1; i++ {
		b.WriteString("101 0 sshd\n")
	}
	facts, warnings, err := parseRemoteScanOutput([]byte(b.String()), "ubuntu@proc-trunc-host")
	if err != nil {
		t.Fatalf("parseRemoteScanOutput: %v", err)
	}
	if len(facts.Processes) != maxScanSSHProcesses {
		t.Fatalf("processes = %d, want trimmed to %d", len(facts.Processes), maxScanSSHProcesses)
	}
	rep, ok := facts.CollectorReports["processes"]
	if !ok || rep.Status != models.CollectorStatusPartial || !rep.Truncated || rep.Authoritative {
		t.Fatalf("processes collector report = %+v (ok=%v), want partial truncated non-authoritative", rep, ok)
	}
	truncatedWarned := false
	for _, warning := range warnings {
		if strings.Contains(strings.ToLower(warning), "truncat") {
			truncatedWarned = true
		}
	}
	if !truncatedWarned {
		t.Fatalf("warnings = %v, want process truncation warning", warnings)
	}
}

func TestBuildSecurityBriefAttackPathReachability(t *testing.T) {
	path := func(title string, reachability *models.ReachabilityDecision) models.AttackPath {
		return models.AttackPath{
			Severity: models.SeverityHigh, Score: 80, Title: title, Summary: title + " summary",
			BlastRadius: "blast", Reachability: reachability,
		}
	}
	brief := BuildSecurityBrief(SecurityBriefInput{
		Hostname: "reachability-host",
		Mode:     "local",
		Explanation: models.HostRiskExplanation{
			Hostname: "reachability-host",
			AttackPaths: []models.AttackPath{
				path("unknown", &models.ReachabilityDecision{State: models.Unknown}),
				path("not observed", &models.ReachabilityDecision{State: models.NotObserved}),
				path("reachable", &models.ReachabilityDecision{State: models.Reachable}),
				path("legacy nil", nil),
			},
		},
	})
	if brief.Checks.AttackPaths != 4 || brief.TotalRisks != 4 {
		t.Fatalf("checks/total risks = %+v/%d, want 4 attack paths and 4 total risks", brief.Checks, brief.TotalRisks)
	}
	if brief.Checks.ReachableRisk != 2 {
		t.Fatalf("reachable risks = %d, want 2 (reachable plus legacy nil only): %+v", brief.Checks.ReachableRisk, brief.Checks)
	}
}

func TestBuildSecurityBriefAttackPathObservedChainAndMultipleCVEs(t *testing.T) {
	path := models.AttackPath{
		Severity:    models.SeverityCritical,
		Score:       95,
		Title:       "Internet-exposed OpenSSL vulnerabilities",
		Summary:     "internet reaches openssl",
		BlastRadius: "hypothetical blast",
		Nodes: []models.GraphNode{
			{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
			{ID: "host", Kind: models.GraphNodeHost, Label: "web-01"},
			{ID: "pkg", Kind: models.GraphNodePackage, Label: "openssl"},
			{ID: "cve1", Kind: models.GraphNodeCVE, Label: "CVE-2026-1111"},
			{ID: "cve2", Kind: models.GraphNodeCVE, Label: "CVE-2026-2222"},
		},
		Edges: []models.GraphEdge{
			{From: "internet", To: "host", Relation: models.GraphEdgeExposes},
			{From: "host", To: "pkg", Relation: models.GraphEdgeDependsOn},
			{From: "pkg", To: "cve1", Relation: models.GraphEdgeVulnerableTo},
			{From: "pkg", To: "cve2", Relation: models.GraphEdgeVulnerableTo},
		},
		Remediation: []string{"Upgrade openssl"},
	}
	brief := BuildSecurityBrief(SecurityBriefInput{
		Hostname: "chain-host",
		Mode:     "local",
		Explanation: models.HostRiskExplanation{
			Hostname:    "chain-host",
			AttackPaths: []models.AttackPath{path},
		},
	})
	if len(brief.TopRisks) != 1 {
		t.Fatalf("top risks = %+v, want one path risk", brief.TopRisks)
	}
	risk := brief.TopRisks[0]
	if !strings.Contains(risk.Evidence, "Internet") || !strings.Contains(risk.Evidence, "->") {
		t.Fatalf("risk evidence = %q, want observed chain", risk.Evidence)
	}
	if strings.Contains(risk.Evidence, "hypothetical blast") {
		t.Fatalf("risk evidence = %q, want observed chain over blast radius", risk.Evidence)
	}
	for _, cve := range []string{"CVE-2026-1111", "CVE-2026-2222"} {
		if !strings.Contains(risk.Evidence, cve) {
			t.Fatalf("risk evidence = %q, missing %s", risk.Evidence, cve)
		}
	}
	if !reflect.DeepEqual(risk.CVEIDs, []string{"CVE-2026-1111", "CVE-2026-2222"}) {
		t.Fatalf("risk CVEIDs = %v, want both CVEs", risk.CVEIDs)
	}
	var rendered bytes.Buffer
	RenderSecurityBrief(&rendered, brief, false)
	output := rendered.String()
	for _, cve := range []string{"CVE-2026-1111", "CVE-2026-2222"} {
		if !strings.Contains(output, cve) {
			t.Fatalf("rendered brief missing %s:\n%s", cve, output)
		}
	}
	if strings.Contains(output, "hypothetical blast") {
		t.Fatalf("rendered brief used blast radius fallback:\n%s", output)
	}
}

func TestMissingSSHConfigClearedAcrossLocalAndAgentPaths(t *testing.T) {
	baseFacts := func() models.SnapshotFacts {
		return models.SnapshotFacts{
			Host: models.HostMetadata{
				Hostname: "missing-ssh-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
			},
			Ports: []models.ListeningSocket{{
				Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true,
			}},
			Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
			SSH:      models.SSHConfig{Present: false, Port: 22, PermitRootLogin: "yes", PasswordAuthentication: "yes"},
			Packages: []models.PackageInfo{{
				Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
			}},
		}
	}
	assertNoSSHFindings := func(t *testing.T, findings []models.Finding) {
		t.Helper()
		for _, finding := range findings {
			if finding.RuleID == analyzer.RuleSSHPasswordAuth || finding.RuleID == analyzer.RuleSSHRootLogin {
				t.Fatalf("missing ssh config produced finding %s: %+v", finding.RuleID, finding)
			}
		}
	}
	assertNoBriefSSHFindings := func(t *testing.T, brief SecurityBrief) {
		t.Helper()
		for _, risk := range brief.TopRisks {
			if risk.RuleID == analyzer.RuleSSHPasswordAuth || risk.RuleID == analyzer.RuleSSHRootLogin {
				t.Fatalf("missing ssh config produced risk %s: %+v", risk.RuleID, risk)
			}
		}
	}
	analyze := func(t *testing.T, facts models.SnapshotFacts) []models.Finding {
		t.Helper()
		policy := models.DefaultPolicy("scan")
		policy.EnableOSV = false
		host := models.Host{ID: "scan-host", WorkspaceID: "scan", Hostname: "missing-ssh-host", Status: models.HostStatusOnline}
		snap := models.Snapshot{ID: "scan-snapshot", WorkspaceID: "scan", HostID: host.ID, Facts: facts}
		return analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, policy, nil).Findings
	}

	t.Run("normalizeScanFacts clears absent ssh config", func(t *testing.T) {
		facts := baseFacts()
		normalizeScanFacts(&facts)
		if !reflect.DeepEqual(facts.SSH, models.SSHConfig{}) {
			t.Fatalf("ssh = %+v, want cleared absent config", facts.SSH)
		}
	})

	t.Run("local runScan clears absent ssh config", func(t *testing.T) {
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		deps := scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				return baseFacts()
			},
			collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
				t.Error("local scan must not invoke SSH collector")
				return models.SnapshotFacts{}, nil, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("offline scan without bundle must not construct OSV client")
				return nil
			},
			now: func() time.Time { return now },
		}
		brief, err := runScan(context.Background(), scanOptions{
			Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err != nil {
			t.Fatalf("runScan local: %v", err)
		}
		assertNoBriefSSHFindings(t, brief)
	})

	t.Run("agent json clears absent ssh config", func(t *testing.T) {
		encoded, err := json.Marshal(baseFacts())
		if err != nil {
			t.Fatalf("marshal agent facts: %v", err)
		}
		raw := append([]byte("===VF_AGENT_JSON===\n"), encoded...)
		facts, _, err := parseRemoteScanOutput(raw, "ubuntu@missing-ssh-host")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if !reflect.DeepEqual(facts.SSH, models.SSHConfig{}) {
			t.Fatalf("ssh = %+v, want cleared absent config", facts.SSH)
		}
		assertNoSSHFindings(t, analyze(t, facts))
	})

	t.Run("ssh runScan clears absent ssh config", func(t *testing.T) {
		encoded, err := json.Marshal(baseFacts())
		if err != nil {
			t.Fatalf("marshal agent facts: %v", err)
		}
		raw := append([]byte("===VF_AGENT_JSON===\n"), encoded...)
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		deps := scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				t.Error("ssh scan must not invoke local collector")
				return models.SnapshotFacts{}
			},
			collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return raw, "", false, nil
				})
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("offline scan without bundle must not construct OSV client")
				return nil
			},
			now: func() time.Time { return now },
		}
		brief, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@missing-ssh-host", Offline: true, Top: 0, SSHPort: 22,
			Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err != nil {
			t.Fatalf("runScan ssh: %v", err)
		}
		if brief.Mode != "ssh" {
			t.Fatalf("brief mode = %q, want ssh", brief.Mode)
		}
		assertNoBriefSSHFindings(t, brief)
	})
}

func TestParseScanSSHFallbackByteOverflowPreservesSectionBoundaries(t *testing.T) {
	cases := []struct {
		name, section, report string
		limit                 int
	}{
		{"dpkg status", "PKG_DPKG_STATUS", "packages", 8388608},
		{"apk db", "PKG_APK_DB", "packages", 4194304},
		{"nft ruleset", "FW_NFT", "firewall", 524288},
	}
	for _, tc := range cases {
		overflows := []struct {
			name, content string
		}{
			{"non-newline overflow byte", strings.Repeat("a", tc.limit+1) + "\n"},
			{"newline overflow byte", strings.Repeat("a", tc.limit) + "\n\n"},
		}
		for _, overflow := range overflows {
			t.Run(tc.name+"/"+overflow.name, func(t *testing.T) {
				raw := "===VF_FALLBACK===\n" +
					"===VF_SECTION:HOST===\n" +
					"os=Linux\nhostname=overflow-host\n" +
					"===VF_SECTION:" + tc.section + "===\n" +
					overflow.content +
					"===VF_SECTION:PORTS===\n" +
					`tcp LISTEN 0 128 0.0.0.0:6379 0.0.0.0:* users:(("redis-server",pid=202,fd=6))` + "\n"
				facts, warnings, err := parseRemoteScanOutput([]byte(raw), "ubuntu@overflow-host")
				if err != nil {
					t.Fatalf("parseRemoteScanOutput: %v", err)
				}
				report, ok := facts.CollectorReports[tc.report]
				if !ok || report.Status != models.CollectorStatusPartial || !report.Truncated || report.Authoritative {
					t.Fatalf("%s collector report = %+v (ok=%v), want partial truncated non-authoritative", tc.report, report, ok)
				}
				if len(facts.Ports) != 1 || facts.Ports[0].Port != 6379 || facts.Ports[0].Process != "redis-server" {
					t.Fatalf("ports after overflow section = %+v, want parsed redis port", facts.Ports)
				}
				truncatedWarned := false
				for _, warning := range warnings {
					if strings.Contains(strings.ToLower(warning), "truncat") {
						truncatedWarned = true
					}
				}
				if !truncatedWarned {
					t.Fatalf("warnings = %v, want truncation warning", warnings)
				}
			})
		}
	}
}

func TestRunScanSurfacesExistingPartialCollectorReport(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{Hostname: "partial-report-host", OS: "linux"},
		Ports: []models.ListeningSocket{{
			Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Process: "sshd", Public: true,
		}},
		SSH:      models.SSHConfig{Present: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny"},
		Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.2-0ubuntu1", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
		CollectorReports: map[string]models.CollectorReport{
			"tls":      {Status: models.CollectorStatusPartial, Truncated: true, Error: "tls collector timed out"},
			"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
		},
	}
	normalized := facts
	warnings := normalizeScanFacts(&normalized)
	warningFound := false
	for _, warning := range warnings {
		if warning == "tls collector timed out" {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("normalizeScanFacts warnings = %v, want partial collector error", warnings)
	}

	deps := scanDeps{
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			return facts
		},
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
		osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
			t.Error("offline scan without bundle must not construct OSV client")
			return nil
		},
		now: func() time.Time { return now },
	}
	brief, err := runScan(context.Background(), scanOptions{
		Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
	}, deps)
	if err != nil {
		t.Fatalf("runScan local: %v", err)
	}
	noteFound := false
	for _, note := range brief.Notes {
		if note == "tls collector timed out" {
			noteFound = true
		}
	}
	if !noteFound {
		t.Fatalf("brief notes = %v, want existing partial collector warning", brief.Notes)
	}
}

func TestParseScanSSHFallbackDpkgQueryRawLineOverflowMarksPartial(t *testing.T) {
	var b strings.Builder
	b.WriteString("===VF_FALLBACK===\n")
	b.WriteString("===VF_SECTION:HOST===\n")
	b.WriteString("os=Linux\nhostname=dpkg-overflow-host\n")
	b.WriteString("===VF_SECTION:PKG_DPKG_QUERY===\n")
	for i := 0; i < maxScanSSHPackages+1; i++ {
		status := "install ok installed"
		if i%10 == 0 {
			status = "deinstall ok config-files"
		}
		fmt.Fprintf(&b, "pkg%d\t1.0\tamd64\t%s\tpkg%d\tUbuntu\tUbuntu Developers\n", i, status, i)
	}
	facts, warnings, err := parseRemoteScanOutput([]byte(b.String()), "ubuntu@dpkg-overflow-host")
	if err != nil {
		t.Fatalf("parseRemoteScanOutput: %v", err)
	}
	if len(facts.Packages) >= maxScanSSHPackages {
		t.Fatalf("parsed packages = %d, want fewer than %d from raw lines", len(facts.Packages), maxScanSSHPackages)
	}
	report, ok := facts.CollectorReports["packages"]
	if !ok || report.Status != models.CollectorStatusPartial || !report.Truncated || report.Authoritative {
		t.Fatalf("packages collector report = %+v (ok=%v), want partial truncated non-authoritative", report, ok)
	}
	warningFound := false
	for _, warning := range warnings {
		if strings.Contains(strings.ToLower(warning), "packages truncated") {
			warningFound = true
		}
	}
	if !warningFound {
		t.Fatalf("warnings = %v, want packages truncation warning", warnings)
	}
}

func TestRunScanRejectsExpiredCollectionAndEmptyFallback(t *testing.T) {
	t.Run("expired local collection deadline", func(t *testing.T) {
		ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
		defer cancel()
		called := false
		deps := scanDeps{
			collectLocal: func(c context.Context, _ collectors.Options) models.SnapshotFacts {
				called = true
				<-c.Done()
				return models.SnapshotFacts{
					Host:     models.HostMetadata{Hostname: "expired-host", OS: "linux"},
					Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.2", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}},
				}
			},
			collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
				t.Error("local scan must not invoke SSH collector")
				return models.SnapshotFacts{}, nil, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("expired scan must not construct OSV client")
				return nil
			},
			now: func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) },
		}
		brief, err := runScan(ctx, scanOptions{
			Offline: true, Top: 0, Timeout: 20 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err == nil {
			t.Fatalf("runScan returned nil error and brief %+v after context deadline exceeded", brief)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("runScan error = %v, want context deadline exceeded", err)
		}
		if !called {
			t.Fatal("collectLocal was not invoked")
		}
	})

	t.Run("all local collectors unavailable", func(t *testing.T) {
		facts := models.SnapshotFacts{
			Host: models.HostMetadata{Hostname: "empty-host", OS: "linux"},
			CollectorReports: map[string]models.CollectorReport{
				"packages": {Status: models.CollectorStatusUnavailable},
				"ports":    {Status: models.CollectorStatusUnavailable},
				"ssh":      {Status: models.CollectorStatusUnavailable},
				"firewall": {Status: models.CollectorStatusUnavailable},
			},
		}
		deps := scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				return facts
			},
			collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
				t.Error("local scan must not invoke SSH collector")
				return models.SnapshotFacts{}, nil, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("scan without evidence must not construct OSV client")
				return nil
			},
			now: func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) },
		}
		brief, err := runScan(context.Background(), scanOptions{
			Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err == nil || !strings.Contains(err.Error(), "no host security evidence collected") {
			t.Fatalf("runScan error = %v (brief=%+v), want no host security evidence collected", err, brief)
		}
	})

	t.Run("empty ssh fallback", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"===VF_SECTION:PORTS===",
			"===VF_SECTION:SSHD_CONFIG===",
			"===VF_SECTION:FW_UFW===",
			"===VF_SECTION:FW_NFT===",
			"===VF_SECTION:FW_IPTABLES===",
			"===VF_SECTION:FW_FIREWALLD===",
			"===VF_SECTION:PROCS===",
			"===VF_SECTION:CONTAINERS===",
		}, "\n")
		deps := scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				t.Error("ssh scan must not invoke local collector")
				return models.SnapshotFacts{}
			},
			collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return []byte(raw), "", false, nil
				})
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("scan without evidence must not construct OSV client")
				return nil
			},
			now: func() time.Time { return time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC) },
		}
		brief, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@empty-ssh-host", Offline: true, Top: 0, SSHPort: 22,
			Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err == nil || !strings.Contains(err.Error(), "no host security evidence collected") {
			t.Fatalf("runScan ssh fallback error = %v (brief=%+v), want no host security evidence collected", err, brief)
		}
	})
}

func TestLoadScanBundleSkipsUnrelatedManifestJSON(t *testing.T) {
	dir := t.TempDir()
	t.Run("manifest first still selects bundle", func(t *testing.T) {
		path := filepath.Join(dir, "manifest-first.tar.gz")
		scanTestWriteTarGzEntries(t, path, []scanTestTarEntry{
			{Name: "manifest.json", Data: []byte(`{"version":1}`)},
			{Name: "advisories/bundle.json", Data: []byte(scanTestBundleJSON)},
		})
		bundle, err := loadScanBundle(context.Background(), path)
		if err != nil {
			t.Fatalf("loadScanBundle: %v", err)
		}
		if bundle == nil || len(bundle.Advisories) != 1 || bundle.Advisories[0].ID != "CVE-2026-4242" {
			t.Fatalf("bundle = %+v, want parsed advisory bundle", bundle)
		}
	})
	t.Run("manifest only rejected", func(t *testing.T) {
		path := filepath.Join(dir, "manifest-only.tar.gz")
		scanTestWriteTarGzEntries(t, path, []scanTestTarEntry{
			{Name: "manifest.json", Data: []byte(`{"version":1}`)},
		})
		_, err := loadScanBundle(context.Background(), path)
		if err == nil || !strings.Contains(err.Error(), "no valid advisory bundle JSON") {
			t.Fatalf("loadScanBundle error = %v, want no valid advisory bundle JSON", err)
		}
	})
}

func TestScanRound3Regressions(t *testing.T) {
	fixedNow := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	t.Run("host-only fallback and empty agent json rejected", func(t *testing.T) {
		cases := []struct {
			name string
			raw  string
		}{
			{
				name: "host metadata only fallback",
				raw: strings.Join([]string{
					"===VF_FALLBACK===",
					"===VF_SECTION:HOST===",
					"os=Linux",
					"kernel=6.8.0",
					"arch=x86_64",
					"hostname=host-only",
					"===VF_SECTION:OS_RELEASE===",
					"ID=ubuntu\nVERSION_ID=\"24.04\"",
				}, "\n"),
			},
			{
				name: "empty agent json",
				raw:  "===VF_AGENT_JSON===\n{}",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				deps := scanDeps{
					collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
						return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
							return []byte(tc.raw), "", false, nil
						})
					},
					now: func() time.Time { return fixedNow },
				}
				brief, err := runScan(context.Background(), scanOptions{
					Target: "ubuntu@host-only", Offline: true, SSHPort: 22,
					Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
				}, deps)
				if err == nil || !strings.Contains(err.Error(), "no host security evidence collected") {
					t.Fatalf("runScan error = %v (brief=%+v), want no host security evidence collected", err, brief)
				}
			})
		}
	})

	t.Run("local and agent firewall backend none does not invent fw-inactive", func(t *testing.T) {
		makeNoneFacts := func() models.SnapshotFacts {
			return models.SnapshotFacts{
				Host:     models.HostMetadata{Hostname: "fw-none-host", OS: "linux"},
				Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.2", Ecosystem: "Ubuntu:22.04"}},
				Ports:    []models.ListeningSocket{{Protocol: "tcp", Port: 80, Process: "nginx", Public: true}},
				Firewall: models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "unknown", Rules: []models.FirewallRule{}},
				CollectorReports: map[string]models.CollectorReport{
					"packages": {Status: models.CollectorStatusComplete, Authoritative: true},
					"ports":    {Status: models.CollectorStatusComplete, Authoritative: true},
					"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
				},
			}
		}
		localBrief, err := runScan(context.Background(), scanOptions{
			Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts { return makeNoneFacts() },
			now:          func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("local runScan: %v", err)
		}
		hasInactiveFW := func(risks []BriefRisk) bool {
			for _, r := range risks {
				if r.RuleID == analyzer.RuleFirewallInactive || strings.Contains(strings.ToLower(r.Title+" "+r.Summary), "inactive firewall") || strings.Contains(r.Summary, analyzer.RuleFirewallInactive) {
					return true
				}
			}
			return false
		}
		if hasInactiveFW(localBrief.TopRisks) {
			t.Fatalf("invented fw-inactive on local backend=none: %+v", localBrief.TopRisks)
		}
		if localBrief.Checks.FirewallCheck {
			t.Fatalf("expected FirewallCheck=false for backend=none, got %+v", localBrief.Checks)
		}
		if !strings.Contains(strings.Join(localBrief.Notes, "\n"), "firewall unavailable: port exposure assumes no host firewall") {
			t.Fatalf("missing firewall uncertainty note: %v", localBrief.Notes)
		}

		agentPayload, err := json.Marshal(makeNoneFacts())
		if err != nil {
			t.Fatalf("marshal agent facts: %v", err)
		}
		agentBrief, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@fw-none-agent", Offline: true, Top: 0, SSHPort: 22,
			Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return append([]byte("===VF_AGENT_JSON===\n"), agentPayload...), "", false, nil
				})
			},
			now: func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("agent runScan: %v", err)
		}
		if hasInactiveFW(agentBrief.TopRisks) {
			t.Fatalf("invented fw-inactive on agent backend=none: %+v", agentBrief.TopRisks)
		}
		if agentBrief.Checks.FirewallCheck {
			t.Fatalf("expected agent FirewallCheck=false, got %+v", agentBrief.Checks)
		}

		partialNoneOnly := models.SnapshotFacts{
			Host:     models.HostMetadata{Hostname: "fw-partial-none", OS: "linux"},
			Firewall: models.FirewallPosture{Backend: "none", Active: false, DefaultInbound: "unknown", Rules: []models.FirewallRule{}},
			CollectorReports: map[string]models.CollectorReport{
				"firewall": {Status: models.CollectorStatusPartial, Error: "ufw permission denied"},
			},
		}
		partialPayload, err := json.Marshal(partialNoneOnly)
		if err != nil {
			t.Fatalf("marshal partial none facts: %v", err)
		}
		if _, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@fw-partial-none", Offline: true, SSHPort: 22,
			Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return append([]byte("===VF_AGENT_JSON===\n"), partialPayload...), "", false, nil
				})
			},
			now: func() time.Time { return fixedNow },
		}); err == nil || !strings.Contains(err.Error(), "no host security evidence collected") {
			t.Fatalf("partial backend=none only error = %v, want no host security evidence collected", err)
		}
		partialWithPkg := makeNoneFacts()
		partialWithPkg.CollectorReports["firewall"] = models.CollectorReport{Status: models.CollectorStatusPartial, Error: "ufw permission denied"}
		partialWithPkgPayload, _ := json.Marshal(partialWithPkg)
		partialBrief, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@fw-partial-pkg", Offline: true, Top: 0, SSHPort: 22,
			Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return append([]byte("===VF_AGENT_JSON===\n"), partialWithPkgPayload...), "", false, nil
				})
			},
			now: func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("partialWithPkg runScan: %v", err)
		}
		if partialBrief.Checks.FirewallCheck || hasInactiveFW(partialBrief.TopRisks) || !strings.Contains(strings.Join(partialBrief.Notes, "\n"), "firewall unavailable: port exposure assumes no host firewall") {
			t.Fatalf("partial backend=none with pkg mishandled: checks=%+v notes=%v risks=%+v", partialBrief.Checks, partialBrief.Notes, partialBrief.TopRisks)
		}

		confirmedInactive := makeNoneFacts()
		confirmedInactive.Firewall = models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow", Rules: []models.FirewallRule{}}
		ufwBrief, err := runScan(context.Background(), scanOptions{
			Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts { return confirmedInactive },
			now:          func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("confirmed inactive ufw runScan: %v", err)
		}
		if !hasInactiveFW(ufwBrief.TopRisks) || !ufwBrief.Checks.FirewallCheck {
			t.Fatalf("expected fw-inactive and FirewallCheck=true for confirmed inactive ufw, got checks=%+v risks=%+v", ufwBrief.Checks, ufwBrief.TopRisks)
		}
	})

	t.Run("ssh drop-in without primary sshd_config does not invent defaults", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=dropin-only",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=101,fd=3))`,
			"===VF_SECTION:SSHD_CONFIG===",
			"---FILE:/etc/ssh/sshd_config.d/99-custom.conf---",
			"MaxAuthTries 3",
		}, "\n")
		brief, err := runScan(context.Background(), scanOptions{
			Target: "ubuntu@dropin-only", Offline: true, Top: 0, SSHPort: 22,
			Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			collectSSH: func(ctx context.Context, opts scanSSHOptions) (models.SnapshotFacts, []string, error) {
				return collectRemoteSSH(ctx, opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
					return []byte(raw), "", false, nil
				})
			},
			now: func() time.Time { return fixedNow },
		})
		if err != nil {
			t.Fatalf("runScan drop-in only: %v", err)
		}
		if brief.Checks.SSHChecked {
			t.Fatalf("expected SSHChecked=false without primary sshd_config, got %+v", brief.Checks)
		}
		for _, r := range brief.TopRisks {
			if r.RuleID == analyzer.RuleSSHPasswordAuth || r.RuleID == analyzer.RuleSSHRootLogin {
				t.Fatalf("invented SSH finding from drop-in only: %+v", r)
			}
		}
	})

	t.Run("standalone finding with ssh_publicly_reachable false is not counted reachable", func(t *testing.T) {
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "ssh-private",
			Mode:     "local",
			Analysis: analyzer.AnalysisResult{
				PostureScore: 80,
				Findings: []models.Finding{
					{
						ID:       "f-ssh-priv",
						RuleID:   analyzer.RuleSSHPasswordAuth,
						Category: models.CategorySSH,
						Severity: models.SeverityMedium,
						Status:   models.FindingStatusOpen,
						Title:    "SSH password authentication is enabled",
						Evidence: map[string]any{"ssh_publicly_reachable": false, "port": 22},
					},
					{
						ID:       "f-exp-false",
						RuleID:   analyzer.RuleExposurePublicPort,
						Category: models.CategoryExposure,
						Severity: models.SeverityMedium,
						Status:   models.FindingStatusOpen,
						Title:    "Internal listener",
						Evidence: map[string]any{"exposed": false, "port": 8080},
					},
				},
			},
		})
		if brief.TotalRisks != 2 || brief.Checks.ReachableRisk != 0 {
			t.Fatalf("TotalRisks=%d ReachableRisk=%d, want 2 and 0", brief.TotalRisks, brief.Checks.ReachableRisk)
		}
	})

	t.Run("remote script disables agent process arg retention and guards sshd_config newline", func(t *testing.T) {
		for _, useSudo := range []bool{false, true} {
			script := buildRemoteScanScript(useSudo)
			if !strings.Contains(script, "VULNFROG_RETAIN_PROCESS_ARGS=false") || !strings.Contains(script, "--retain-process-args=false") {
				t.Fatalf("script (sudo=%v) missing process arg redaction override: %s", useSudo, script)
			}
			if !strings.Contains(script, `r cat "$1" || true; printf '\n'`) {
				t.Fatalf("script (sudo=%v) missing trailing newline guard in rd(): %s", useSudo, script)
			}
		}
		if _, err := exec.LookPath("sh"); err == nil {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "sshd_config")
			if err := os.WriteFile(cfgPath, []byte("PasswordAuthentication no"), 0o600); err != nil {
				t.Fatalf("write sshd_config: %v", err)
			}
			cmd := exec.Command("sh", "-c", `r() { "$@" 2>/dev/null; }; rd() { r test -r "$1" || return 0; printf '%s\n' "---FILE:$1---"; r cat "$1" || true; printf '\n'; }; printf '%s\n' '===VF_FALLBACK===' '===VF_SECTION:SSHD_CONFIG==='; rd "$1"; printf '%s\n' '===VF_SECTION:FW_UFW===' 'Status: active'`, "--", cfgPath)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("sh rd test failed: %v: %s", err, out)
			}
			facts, _, err := parseRemoteScanOutput(out, "ubuntu@newline-host")
			if err != nil {
				t.Fatalf("parseRemoteScanOutput: %v", err)
			}
			if !facts.Firewall.Active || facts.Firewall.Backend != "ufw" {
				t.Fatalf("unterminated sshd_config swallowed FW_UFW: %+v", facts.Firewall)
			}
		}
	})

	t.Run("remote collection deadline checked even when collectSSH returns nil error", func(t *testing.T) {
		parentCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		deps := scanDeps{
			collectSSH: func(ctx context.Context, _ scanSSHOptions) (models.SnapshotFacts, []string, error) {
				<-ctx.Done()
				return models.SnapshotFacts{
					Host:     models.HostMetadata{Hostname: "late-remote"},
					Packages: []models.PackageInfo{{Name: "openssl", Version: "3.0.2"}},
				}, nil, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				t.Error("expired remote collection must not proceed to OSV/analysis")
				return nil
			},
			now: func() time.Time { return fixedNow },
		}
		_, err := runScan(parentCtx, scanOptions{
			Target: "ubuntu@late-remote", Offline: false, SSHPort: 22,
			Timeout: 1500 * time.Millisecond, TLSMinVer: tls.VersionTLS12,
		}, deps)
		if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "collect ssh host") {
			t.Fatalf("runScan late remote error = %v, want collect ssh host DeadlineExceeded", err)
		}
		if parentCtx.Err() != nil {
			t.Fatalf("expected parent context still active when collectCtx expired, got %v", parentCtx.Err())
		}
	})

	t.Run("invalid manifest types or nulls do not shadow valid bundle", func(t *testing.T) {
		dir := t.TempDir()
		for _, tc := range []struct {
			name     string
			manifest string
		}{
			{name: "wrong type advisories", manifest: `{"advisories":12}`},
			{name: "null advisories", manifest: `{"advisories":null}`},
		} {
			t.Run(tc.name+" followed by valid bundle", func(t *testing.T) {
				p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+"-valid.tar.gz")
				scanTestWriteTarGzEntries(t, p, []scanTestTarEntry{
					{Name: "manifest.json", Data: []byte(tc.manifest)},
					{Name: "advisories/bundle.json", Data: []byte(scanTestBundleJSON)},
				})
				bundle, err := loadScanBundle(context.Background(), p)
				if err != nil {
					t.Fatalf("loadScanBundle: %v", err)
				}
				if bundle == nil || len(bundle.Advisories) != 1 || bundle.Advisories[0].ID != "CVE-2026-4242" {
					t.Fatalf("bundle = %+v, want real bundle", bundle)
				}
			})
			t.Run(tc.name+" alone rejected", func(t *testing.T) {
				p := filepath.Join(dir, strings.ReplaceAll(tc.name, " ", "-")+"-only.tar.gz")
				scanTestWriteTarGzEntries(t, p, []scanTestTarEntry{
					{Name: "manifest.json", Data: []byte(tc.manifest)},
				})
				if _, err := loadScanBundle(context.Background(), p); err == nil {
					t.Fatalf("expected error for invalid manifest-only archive %s", tc.manifest)
				}
			})
		}
	})
}

func TestScanGreptileRegressions(t *testing.T) {
	t.Run("ssh error output sanitized of ANSI and control sequences", func(t *testing.T) {
		opts := scanSSHOptions{Target: "ops@host", Port: 22, Timeout: 5 * time.Second}
		_, _, err := collectRemoteSSH(context.Background(), opts, func(_ context.Context, _ []string, _ int) ([]byte, string, bool, error) {
			return nil, "\x1b[31mPermission denied\x1b[0m\x07\r\nbanner\x1b]0;pwn\x07", false, errors.New("exit status 255")
		})
		if err == nil {
			t.Fatal("expected ssh error")
		}
		if strings.ContainsAny(err.Error(), "\x1b\x07\r") {
			t.Fatalf("unsanitized control sequence in ssh error: %q", err.Error())
		}
		if !strings.Contains(err.Error(), "Permission denied") {
			t.Fatalf("sanitized ssh error lost diagnostic text: %q", err.Error())
		}
	})

	t.Run("ssh args disable forwarding and script disables ebpf on agent fast path", func(t *testing.T) {
		args := buildScanSSHArgs(scanSSHOptions{Target: "ops@host", Port: 2222, Identity: "/tmp/id_ed25519"}, "true")
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-o ClearAllForwardings=yes") {
			t.Fatalf("ssh args missing ClearAllForwardings=yes: %v", args)
		}
		for _, useSudo := range []bool{false, true} {
			script := buildRemoteScanScript(useSudo)
			if !strings.Contains(script, "VULNFROG_ENABLE_EBPF=false") || !strings.Contains(script, "--enable-ebpf=false") {
				t.Fatalf("remote script (sudo=%t) missing explicit eBPF disable override:\n%s", useSudo, script)
			}
		}
	})

	t.Run("iptables ipv4 drop with ip6tables allow exposes public ipv6 service", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=dualstack-1",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:5432 0.0.0.0:* users:(("postgres",pid=10,fd=3))`,
			`tcp LISTEN 0 128 [2001:db8::1]:6379 [::]:* users:(("redis-server",pid=11,fd=4))`,
			"===VF_SECTION:FW_IPTABLES===",
			"-P INPUT DROP",
			"-P OUTPUT ACCEPT",
			"===VF_SECTION:FW_IP6TABLES===",
			"-P INPUT ACCEPT",
			"-P OUTPUT ACCEPT",
		}, "\n")
		facts, notes, err := parseRemoteScanOutput([]byte(raw), "ops@dualstack-1")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if facts.CollectorReports["firewall"].Status != models.CollectorStatusComplete {
			t.Fatalf("firewall report = %+v, want complete when both families inspected (notes=%v)", facts.CollectorReports["firewall"], notes)
		}
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "h1", WorkspaceID: "scan", Hostname: "dualstack-1"}
		snap := models.Snapshot{ID: "s1", WorkspaceID: "scan", HostID: "h1", CollectedAt: now, Facts: facts}
		res := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, models.Policy{ComplianceBaseline: models.BaselineStandard}, nil)
		foundV6Exposed := false
		for _, f := range res.Findings {
			if f.RuleID == analyzer.RuleExposureSensitive && f.Port == 6379 {
				foundV6Exposed = true
			}
			if f.RuleID == analyzer.RuleExposureSensitive && f.Port == 5432 {
				t.Fatalf("IPv4 postgres should remain firewalled, got exposed finding: %+v", f)
			}
		}
		if !foundV6Exposed {
			t.Fatalf("expected exposed IPv6 redis finding, got: %+v", res.Findings)
		}
	})

	t.Run("iptables without ip6tables marks partial and does not hide ipv6 listener", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=v4only-probe",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 [::]:6379 [::]:* users:(("redis-server",pid=11,fd=4))`,
			"===VF_SECTION:FW_IPTABLES===",
			"-P INPUT DROP",
			"-P OUTPUT ACCEPT",
			"===VF_SECTION:FW_IP6TABLES===",
		}, "\n")
		facts, notes, err := parseRemoteScanOutput([]byte(raw), "ops@v4only-probe")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if rep := facts.CollectorReports["firewall"]; rep.Status != models.CollectorStatusPartial || rep.Authoritative {
			t.Fatalf("firewall report = %+v, want partial non-authoritative", rep)
		}
		if !strings.Contains(strings.Join(notes, "\n"), "ip6tables unavailable") {
			t.Fatalf("notes missing ip6tables warning: %v", notes)
		}
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "h1", WorkspaceID: "scan", Hostname: "v4only-probe"}
		snap := models.Snapshot{ID: "s1", WorkspaceID: "scan", HostID: "h1", CollectedAt: now, Facts: facts}
		res := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, models.Policy{ComplianceBaseline: models.BaselineStandard}, nil)
		foundV6Exposed := false
		for _, f := range res.Findings {
			if f.RuleID == analyzer.RuleExposureSensitive && f.Port == 6379 {
				foundV6Exposed = true
			}
			if f.RuleID == analyzer.RuleFirewallInactive {
				t.Fatalf("unexpected false fw-inactive on partial firewall: %+v", f)
			}
		}
		if !foundV6Exposed {
			t.Fatalf("uninspected IPv6 listener should not be hidden as blocked, findings=%+v", res.Findings)
		}
	})

	t.Run("sshd_config without sshd -T and unreadable include avoids false password-auth finding", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=ubuntu-hardened",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))`,
			"===VF_SECTION:SSHD_T===",
			"===VF_SECTION:SSHD_CONFIG===",
			"---FILE:/etc/ssh/sshd_config---",
			"Include /etc/ssh/sshd_config.d/*.conf",
			"Port 22",
			"---UNREADABLE:/etc/ssh/sshd_config.d/50-cloud-init.conf---",
		}, "\n")
		facts, notes, err := parseRemoteScanOutput([]byte(raw), "ops@ubuntu-hardened")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if rep := facts.CollectorReports["ssh"]; rep.Status != models.CollectorStatusPartial || rep.Authoritative {
			t.Fatalf("ssh report = %+v, want partial non-authoritative", rep)
		}
		if len(facts.SSH.UnreadableIncludes) == 0 {
			t.Fatalf("expected UnreadableIncludes populated, got %+v", facts.SSH)
		}
		if facts.SSH.PasswordAuthentication != "" {
			t.Fatalf("synthesized PasswordAuthentication = %q, want empty when unconfirmed", facts.SSH.PasswordAuthentication)
		}
		if !strings.Contains(strings.Join(notes, "\n"), "ssh config incomplete") {
			t.Fatalf("expected ssh incomplete note, got %v", notes)
		}
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "h1", WorkspaceID: "scan", Hostname: "ubuntu-hardened"}
		snap := models.Snapshot{ID: "s1", WorkspaceID: "scan", HostID: "h1", CollectedAt: now, Facts: facts}
		res := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, models.Policy{ComplianceBaseline: models.BaselineStandard}, nil)
		for _, f := range res.Findings {
			if f.RuleID == analyzer.RuleSSHPasswordAuth {
				t.Fatalf("unexpected false ssh-password-auth finding when include unreadable: %+v", f)
			}
		}
	})

	t.Run("bundle loader rejects non-regular files and honors cancelled context", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := loadScanBundle(context.Background(), dir); err == nil || !strings.Contains(err.Error(), "regular file") {
			t.Fatalf("loadScanBundle(dir) err = %v, want regular file error", err)
		}
		cancelled, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := loadScanBundle(cancelled, filepath.Join(dir, "bundle.json")); !errors.Is(err, context.Canceled) {
			t.Fatalf("loadScanBundle(cancelled) err = %v, want context.Canceled", err)
		}
		if mkfifoBin, err := exec.LookPath("mkfifo"); err == nil {
			fifoPath := filepath.Join(dir, "pipe.json")
			if err := exec.Command(mkfifoBin, fifoPath).Run(); err == nil {
				ctx, c := context.WithTimeout(context.Background(), 2*time.Second)
				defer c()
				if _, err := loadScanBundle(ctx, fifoPath); err == nil || !strings.Contains(err.Error(), "regular file") {
					t.Fatalf("loadScanBundle(fifo) err = %v, want regular file error without blocking", err)
				}
			}
		}
	})

	t.Run("standalone posture finding without reachability evidence does not count as reachable", func(t *testing.T) {
		fwFinding := models.Finding{
			ID: "f-fw", RuleID: analyzer.RuleFirewallDefaultAllow, Category: models.CategoryFirewall,
			Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title: "Firewall default inbound policy is allow", Evidence: map[string]any{"backend": "ufw"},
		}
		expFinding := models.Finding{
			ID: "f-exp", RuleID: analyzer.RuleExposureSensitive, Category: models.CategoryExposure,
			Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title: "Sensitive service port 6379 exposed", Evidence: map[string]any{"firewall_status": analyzer.FirewallStatusExposed, "port": 6379},
		}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "loopback-only",
			Facts:    models.SnapshotFacts{Firewall: models.FirewallPosture{Backend: "ufw", Active: true}},
			Analysis: analyzer.AnalysisResult{Findings: []models.Finding{fwFinding}, PostureScore: 70},
		})
		if brief.TotalRisks != 1 || brief.Checks.ReachableRisk != 0 {
			t.Fatalf("loopback posture brief = total %d reachable %d, want 1/0", brief.TotalRisks, brief.Checks.ReachableRisk)
		}
		var out bytes.Buffer
		RenderSecurityBrief(&out, brief, false)
		if !strings.Contains(out.String(), "0 reachable, 1 total risk") {
			t.Fatalf("unexpected render output:\n%s", out.String())
		}
		brief2 := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "exposed-host",
			Analysis: analyzer.AnalysisResult{Findings: []models.Finding{fwFinding, expFinding}, PostureScore: 40},
		})
		if brief2.TotalRisks != 2 || brief2.Checks.ReachableRisk != 1 {
			t.Fatalf("mixed brief = total %d reachable %d, want 2/1", brief2.TotalRisks, brief2.Checks.ReachableRisk)
		}
	})

	t.Run("ssh next-step command preserves port and identity", func(t *testing.T) {
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname:    "prod-1",
			Target:      "ops@prod-1",
			Mode:        "ssh",
			SSHPort:     2222,
			SSHIdentity: "/tmp/my key.pem",
		})
		want := "continuous monitoring on ops@prod-1 -> vulnfrog enroll ssh ops@prod-1 --ssh-port 2222 --ssh-identity '/tmp/my key.pem' (for unenrolled hosts, or deploy a hub: vulnfrog setup --deploy ops@prod-1 --install-agent --base-url https://<domain> --ssh-port 2222 --ssh-identity '/tmp/my key.pem')"
		if brief.NextStep != want {
			t.Fatalf("NextStep = %q, want %q", brief.NextStep, want)
		}
		defaultBrief := BuildSecurityBrief(SecurityBriefInput{Hostname: "prod-1", Target: "ops@prod-1", Mode: "ssh", SSHPort: 22})
		if strings.Contains(defaultBrief.NextStep, "--ssh-port") || strings.Contains(defaultBrief.NextStep, "--ssh-identity") {
			t.Fatalf("default ssh NextStep should omit default port/empty identity: %q", defaultBrief.NextStep)
		}
	})

	t.Run("ip6tables missing INPUT policy marks partial and does not hide ipv6 listener", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=partial-ip6",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 [2001:db8::1]:6379 [::]:* users:(("redis-server",pid=11,fd=4))`,
			"===VF_SECTION:FW_IPTABLES===",
			"-P INPUT DROP",
			"-P OUTPUT ACCEPT",
			"===VF_SECTION:FW_IP6TABLES===",
			"-P OUTPUT ACCEPT",
		}, "\n")
		facts, _, err := parseRemoteScanOutput([]byte(raw), "ops@partial-ip6")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if rep := facts.CollectorReports["firewall"]; rep.Status != models.CollectorStatusPartial || rep.Authoritative {
			t.Fatalf("firewall report = %+v, want partial non-authoritative when ip6tables lacks INPUT policy", rep)
		}
		now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
		host := models.Host{ID: "h1", WorkspaceID: "scan", Hostname: "partial-ip6"}
		snap := models.Snapshot{ID: "s1", WorkspaceID: "scan", HostID: "h1", CollectedAt: now, Facts: facts}
		res := analyzer.New(nil).Analyze(context.Background(), "scan", host, snap, nil, models.Policy{ComplianceBaseline: models.BaselineStandard}, nil)
		foundV6Exposed := false
		for _, f := range res.Findings {
			if f.RuleID == analyzer.RuleExposureSensitive && f.Port == 6379 {
				foundV6Exposed = true
			}
		}
		if !foundV6Exposed {
			t.Fatalf("public IPv6 listener hidden when ip6tables lacked INPUT policy: %+v", res.Findings)
		}
	})

	t.Run("quoted Include without sshd -T does not emit false password-auth finding", func(t *testing.T) {
		raw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"hostname=quoted-include",
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=10,fd=3))`,
			"===VF_SECTION:SSHD_T===",
			"===VF_SECTION:SSHD_CONFIG===",
			"---FILE:/etc/ssh/sshd_config---",
			`Include "/etc/ssh/sshd_config.d/*.conf"`,
			"Port 22",
			"---FILE:/etc/ssh/sshd_config.d/50-hardening.conf---",
			"PasswordAuthentication no",
		}, "\n")
		facts, _, err := parseRemoteScanOutput([]byte(raw), "ops@quoted-include")
		if err != nil {
			t.Fatalf("parseRemoteScanOutput: %v", err)
		}
		if facts.SSH.PasswordAuthentication != "" {
			t.Fatalf("quoted include kept synthesized PasswordAuthentication = %q, want empty", facts.SSH.PasswordAuthentication)
		}
		if len(facts.SSH.UnreadableIncludes) == 0 {
			t.Fatalf("expected quoted include recorded in UnreadableIncludes: %+v", facts.SSH)
		}
	})

	t.Run("remote script checks sshd_config.d permissions at shell glob privilege level", func(t *testing.T) {
		script := buildRemoteScanScript(true)
		if !strings.Contains(script, "if [ -r /etc/ssh/sshd_config.d ] && [ -x /etc/ssh/sshd_config.d ]; then") {
			t.Fatalf("remote script should test sshd_config.d readability at shell glob privilege level:\n%s", script)
		}
	})
}

func writeScanPolicyTestFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write scan policy file: %v", err)
	}
	return p
}

func TestScanPolicyFileLoader(t *testing.T) {
	t.Parallel()
	yamlPath := writeScanPolicyTestFile(t, "policy.yaml", "cert_warn_days: 90\ncert_high_days: 60\ncompliance_baseline: fedramp_moderate\nadditional_sensitive_ports: [8888, 5432, 8888]\n")
	policy, err := loadScanPolicy(yamlPath)
	if err != nil {
		t.Fatalf("load yaml policy: %v", err)
	}
	if policy.CertWarnDays != 90 || policy.CertHighDays != 60 || policy.ComplianceBaseline != models.BaselineFedRAMPModerate || !reflect.DeepEqual(policy.AdditionalSensitivePorts, []int{5432, 8888}) {
		t.Fatalf("yaml policy = %+v", policy)
	}
	jsonPath := writeScanPolicyTestFile(t, "policy.json", `{"cert_warn_days": 45, "additional_sensitive_ports": [9000]}`)
	policy, err = loadScanPolicy(jsonPath)
	if err != nil {
		t.Fatalf("load json policy: %v", err)
	}
	if policy.CertWarnDays != 45 || policy.CertHighDays != 7 || policy.ComplianceBaseline != models.BaselineStandard || !reflect.DeepEqual(policy.AdditionalSensitivePorts, []int{9000}) {
		t.Fatalf("json policy defaults/overrides = %+v", policy)
	}
	defaultPath := writeScanPolicyTestFile(t, "empty.yaml", "{}\n")
	policy, err = loadScanPolicy(defaultPath)
	if err != nil {
		t.Fatalf("load default policy: %v", err)
	}
	if policy.CertWarnDays != 30 || policy.CertHighDays != 7 || policy.ComplianceBaseline != models.BaselineStandard || len(policy.AdditionalSensitivePorts) != 0 {
		t.Fatalf("default policy = %+v", policy)
	}

	dir := t.TempDir()
	invalid := map[string]string{
		"negative warn":      "cert_warn_days: -1\n",
		"negative high":      "cert_high_days: -1\n",
		"bad baseline":       "compliance_baseline: bogus\n",
		"bad port":           "additional_sensitive_ports: [0]\n",
		"oversize port":      "additional_sensitive_ports: [70000]\n",
		"unknown field":      "cert_warn_days: 30\nunknown: true\n",
		"malformed":          "cert_warn_days: [\n",
		"duplicate document": "cert_warn_days: 30\n---\ncert_high_days: 7\n",
	}
	for name, body := range invalid {
		path := writeScanPolicyTestFile(t, "bad.yaml", body)
		if _, err := loadScanPolicy(path); err == nil {
			t.Fatalf("invalid policy %q accepted", name)
		}
	}
	big := writeScanPolicyTestFile(t, "big.yaml", strings.Repeat("a", (64<<10)+1))
	if _, err := loadScanPolicy(big); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversize policy error = %v", err)
	}
	if _, err := loadScanPolicy(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("directory policy error = %v", err)
	}
}

func TestCmdScanPolicyFileAppliedToAnalyzer(t *testing.T) {
	t.Parallel()
	scanTestClearTLSEnv(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	policyPath := writeScanPolicyTestFile(t, "policy.yaml", "cert_warn_days: 90\ncert_high_days: 60\nadditional_sensitive_ports: [8888]\n")
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "policy-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
		Ports:    []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8888, Public: true}},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: false, DefaultInbound: "allow"},
		TLSCerts: []models.TLSCertInfo{{Source: "tls", Target: "https://policy-host:443", Subject: "policy-host", DaysRemaining: 80, NotAfter: now.Add(80 * 24 * time.Hour)}},
		CollectorReports: map[string]models.CollectorReport{
			"ssh":      {Status: models.CollectorStatusComplete, Authoritative: true},
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
		},
	}
	deps := scanDeps{
		localOS: "linux",
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			return facts
		},
		osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
			t.Error("offline scan without bundle must not construct OSV client")
			return nil
		},
		now: func() time.Time { return now },
	}
	brief, err := runScan(context.Background(), scanOptions{Offline: true, Top: 50, Timeout: 20 * time.Second, TLSMinVer: tls.VersionTLS12, PolicyFile: policyPath}, deps)
	if err != nil {
		t.Fatalf("runScan with policy file: %v", err)
	}
	foundSensitive, foundCert := false, false
	for _, risk := range brief.TopRisks {
		if strings.Contains(strings.ToLower(risk.Title), "sensitive") && strings.Contains(risk.Title, "8888") {
			foundSensitive = true
		}
		if strings.Contains(risk.Title, "TLS certificate expires soon") || risk.RuleID == analyzer.RuleTLSExpiringSoon {
			foundCert = true
		}
	}
	if !foundSensitive || !foundCert {
		t.Fatalf("policy file not applied to analyzer: sensitive=%t cert=%t risks=%+v", foundSensitive, foundCert, brief.TopRisks)
	}

	var out, errBuf bytes.Buffer
	app := newApp(&out, &errBuf)
	app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	bad := writeScanPolicyTestFile(t, "bad.yaml", "cert_warn_days: -1\n")
	if code := app.cmdScanWithDeps([]string{"--offline", "--policy-file", bad}, globalFlags{}, scanDeps{localOS: "linux"}); code != 2 {
		t.Fatalf("invalid scan policy exit=%d stderr=%s", code, errBuf.String())
	}
	missing := filepath.Join(t.TempDir(), "missing.yaml")
	code := app.cmdScanWithDeps([]string{"--offline", "--policy-file", missing}, globalFlags{}, scanDeps{localOS: "linux"})
	if code != 2 || !strings.Contains(errBuf.String(), "no such file") {
		t.Fatalf("missing scan policy exit=%d stderr=%s", code, errBuf.String())
	}
}

func TestCmdScanReadsPolicyFileOnce(t *testing.T) {
	t.Parallel()
	scanTestClearTLSEnv(t)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	policyPath := writeScanPolicyTestFile(t, "policy.yaml", "cert_warn_days: 90\nadditional_sensitive_ports: [8888]\n")
	facts := models.SnapshotFacts{
		Host:     models.HostMetadata{Hostname: "policy-host", OS: "linux", Arch: "amd64"},
		Firewall: models.FirewallPosture{Backend: "ufw", Active: true},
		CollectorReports: map[string]models.CollectorReport{
			"firewall": {Status: models.CollectorStatusComplete, Authoritative: true},
		},
	}
	deps := scanDeps{
		localOS: "linux",
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			if err := os.Remove(policyPath); err != nil {
				t.Errorf("remove policy file during collect: %v", err)
			}
			return facts
		},
		osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
			t.Error("offline scan without bundle must not construct OSV client")
			return nil
		},
		now: func() time.Time { return now },
	}
	var out, errBuf bytes.Buffer
	app := newApp(&out, &errBuf)
	app.configPath = filepath.Join(t.TempDir(), "config.yaml")
	if code := app.cmdScanWithDeps([]string{"--offline", "--policy-file", policyPath}, globalFlags{}, deps); code != 0 {
		t.Fatalf("scan with policy file exit=%d stderr=%s", code, errBuf.String())
	}
	if _, err := os.Stat(policyPath); !os.IsNotExist(err) {
		t.Fatalf("policy file was not removed during collect: %v", err)
	}
}

func TestSecurityBriefAttackPathSixtyCVEsCappedAtThree(t *testing.T) {
	nodes := []models.GraphNode{
		{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
		{ID: "host", Kind: models.GraphNodeHost, Label: "web-01"},
		{ID: "pkg", Kind: models.GraphNodePackage, Label: "openssl"},
	}
	edges := []models.GraphEdge{
		{From: "internet", To: "host", Relation: models.GraphEdgeExposes},
		{From: "host", To: "pkg", Relation: models.GraphEdgeDependsOn},
	}
	cveIDs := make([]string, 0, 60)
	for i := 1; i <= 60; i++ {
		label := fmt.Sprintf("CVE-2026-%04d", i)
		cveIDs = append(cveIDs, label)
		node := models.GraphNode{
			ID:       "cve:" + label,
			Kind:     models.GraphNodeCVE,
			Label:    label,
			Severity: models.SeverityMedium,
			Metadata: map[string]any{"epss_score": 0.01},
		}
		switch label {
		case "CVE-2026-0042":
			node.Severity = models.SeverityHigh
			node.Metadata = map[string]any{"kev": true, "epss_score": 0.90}
		case "CVE-2026-0050":
			node.Severity = models.SeverityHigh
			node.Metadata = map[string]any{"kev": true, "epss_score": 0.10}
		case "CVE-2026-0007":
			node.Severity = models.SeverityCritical
			node.Metadata = map[string]any{"epss_score": 0.99}
		}
		nodes = append(nodes, node)
		edges = append(edges, models.GraphEdge{From: "pkg", To: node.ID, Relation: models.GraphEdgeVulnerableTo})
	}
	brief := BuildSecurityBrief(SecurityBriefInput{
		Hostname: "sixty-host",
		Mode:     "local",
		Explanation: models.HostRiskExplanation{
			Hostname: "sixty-host",
			AttackPaths: []models.AttackPath{{
				Severity: models.SeverityCritical, Score: 90,
				Title: "Internet-exposed package vulnerabilities", Summary: "web-01 is exposed",
				BlastRadius: "hypothetical blast", Nodes: nodes, Edges: edges,
			}},
		},
	})
	if len(brief.TopRisks) != 1 {
		t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
	}
	risk := brief.TopRisks[0]
	topThree := map[string]bool{"CVE-2026-0042": true, "CVE-2026-0050": true, "CVE-2026-0007": true}
	wantSegment := "cves CVE-2026-0042, CVE-2026-0050, CVE-2026-0007 (+57 more)"
	if !strings.Contains(risk.Evidence, wantSegment) {
		t.Fatalf("evidence = %q, want %q", risk.Evidence, wantSegment)
	}
	if strings.Contains(risk.Evidence, "hypothetical blast") {
		t.Fatalf("evidence used blast radius fallback: %q", risk.Evidence)
	}
	if !reflect.DeepEqual(risk.CVEIDs, cveIDs) {
		t.Fatalf("risk CVEIDs = %v, want all 60 in original order", risk.CVEIDs)
	}
	encoded, err := json.Marshal(brief)
	if err != nil {
		t.Fatalf("marshal brief: %v", err)
	}
	var decoded SecurityBrief
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal brief: %v", err)
	}
	if len(decoded.TopRisks) != 1 || !reflect.DeepEqual(decoded.TopRisks[0].CVEIDs, cveIDs) {
		t.Fatalf("json CVEIDs = %v, want all 60 in original order", decoded.TopRisks)
	}
	var rendered bytes.Buffer
	RenderSecurityBrief(&rendered, brief, false)
	output := rendered.String()
	if !strings.Contains(output, wantSegment) {
		t.Fatalf("rendered brief missing capped segment:\n%s", output)
	}
	for id := range topThree {
		if got := strings.Count(output, id); got != 1 {
			t.Fatalf("top CVE %s appears %d times in rendered brief, want 1:\n%s", id, got, output)
		}
	}
	for _, id := range cveIDs {
		if topThree[id] {
			continue
		}
		if strings.Contains(output, id) {
			t.Fatalf("unranked CVE %s leaked into rendered brief:\n%s", id, output)
		}
	}
}

func TestSecurityBriefAttackPathDuplicateCVENodes(t *testing.T) {
	nodes := []models.GraphNode{
		{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
		{ID: "host", Kind: models.GraphNodeHost, Label: "web-01"},
		{ID: "pkg", Kind: models.GraphNodePackage, Label: "openssl"},
		{ID: "cve:0001", Kind: models.GraphNodeCVE, Label: "CVE-2026-0001", Severity: models.SeverityMedium, Metadata: map[string]any{"epss_score": 0.10}},
		{ID: "cve:0002", Kind: models.GraphNodeCVE, Label: "CVE-2026-0002", Severity: models.SeverityHigh, Metadata: map[string]any{"epss_score": 0.50}},
		{ID: "cve:0001", Kind: models.GraphNodeCVE, Label: "CVE-2026-0001", Severity: models.SeverityCritical, Metadata: map[string]any{"epss_score": 0.20}},
		{ID: "cve:0003a", Kind: models.GraphNodeCVE, Label: "CVE-2026-0003", Severity: models.SeverityLow, Metadata: map[string]any{}},
		{ID: "cve:0004a", Kind: models.GraphNodeCVE, Label: "CVE-2026-0004", Severity: models.SeverityCritical, Metadata: map[string]any{"epss_score": 0.90}},
		{ID: "cve:0003b", Kind: models.GraphNodeCVE, Label: "CVE-2026-0003", Severity: models.SeverityLow, Metadata: map[string]any{"kev": "YES"}},
		{ID: "cve:0004b", Kind: models.GraphNodeCVE, Label: "CVE-2026-0004", Severity: models.SeverityCritical, Metadata: map[string]any{"epss_score": "0.95"}},
	}
	originalOrder := []string{
		"CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0001", "CVE-2026-0003",
		"CVE-2026-0004", "CVE-2026-0003", "CVE-2026-0004",
	}
	brief := BuildSecurityBrief(SecurityBriefInput{
		Hostname: "duplicate-host",
		Mode:     "local",
		Explanation: models.HostRiskExplanation{
			Hostname: "duplicate-host",
			AttackPaths: []models.AttackPath{{
				Severity: models.SeverityCritical, Score: 90,
				Title: "Internet-exposed package vulnerabilities", Summary: "web-01 is exposed",
				BlastRadius: "blast", Nodes: nodes,
			}},
		},
	})
	if len(brief.TopRisks) != 1 {
		t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
	}
	risk := brief.TopRisks[0]
	wantSegment := "cves CVE-2026-0003, CVE-2026-0004, CVE-2026-0001 (+1 more)"
	if !strings.Contains(risk.Evidence, wantSegment) {
		t.Fatalf("evidence = %q, want deduplicated merged ranking %q", risk.Evidence, wantSegment)
	}
	if !reflect.DeepEqual(risk.CVEIDs, originalOrder) {
		t.Fatalf("risk CVEIDs = %v, want original JSON order %v", risk.CVEIDs, originalOrder)
	}
	var rendered bytes.Buffer
	RenderSecurityBrief(&rendered, brief, false)
	output := rendered.String()
	for _, id := range []string{"CVE-2026-0003", "CVE-2026-0004", "CVE-2026-0001"} {
		if got := strings.Count(output, id); got != 1 {
			t.Fatalf("deduplicated CVE %s appears %d times in rendered brief, want 1:\n%s", id, got, output)
		}
	}
	if strings.Contains(output, "CVE-2026-0002") {
		t.Fatalf("ranked out CVE-2026-0002 leaked into rendered brief:\n%s", output)
	}
}

func TestSecurityBriefRenderedCVENonDuplication(t *testing.T) {
	t.Run("single CVE attack path", func(t *testing.T) {
		const cve = "CVE-2026-AAAA"
		path := models.AttackPath{
			Severity: models.SeverityHigh, Score: 80,
			Title:   "Internet-exposed edge is vulnerable to " + cve,
			Summary: "edge is exposed", BlastRadius: "hypothetical blast",
			Nodes: []models.GraphNode{
				{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
				{ID: "host", Kind: models.GraphNodeHost, Label: "edge-01"},
				{ID: "pkg", Kind: models.GraphNodePackage, Label: "openssl"},
				{ID: "cve", Kind: models.GraphNodeCVE, Label: cve},
			},
			Edges: []models.GraphEdge{
				{From: "internet", To: "host", Relation: models.GraphEdgeExposes},
				{From: "host", To: "pkg", Relation: models.GraphEdgeDependsOn},
				{From: "pkg", To: "cve", Relation: models.GraphEdgeVulnerableTo},
			},
		}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "single-cve-host", Mode: "local",
			Explanation: models.HostRiskExplanation{Hostname: "single-cve-host", AttackPaths: []models.AttackPath{path}},
		})
		risk := brief.TopRisks[0]
		if risk.Evidence != "Internet -> edge-01 -> openssl" {
			t.Fatalf("evidence = %q, want chain without repeated CVE", risk.Evidence)
		}
		if !reflect.DeepEqual(risk.CVEIDs, []string{cve}) {
			t.Fatalf("risk CVEIDs = %v, want %s preserved", risk.CVEIDs, cve)
		}
		var out bytes.Buffer
		RenderSecurityBrief(&out, brief, false)
		rendered := out.String()
		if got := strings.Count(rendered, cve); got != 1 {
			t.Fatalf("single CVE %s appears %d times in rendered brief, want 1:\n%s", cve, got, rendered)
		}
	})

	t.Run("standalone RuleCVEPackage finding", func(t *testing.T) {
		finding := models.Finding{
			ID: "f-pkg", Fingerprint: "f-pkg", RuleID: analyzer.RuleCVEPackage,
			Category: models.CategoryCVE, Severity: models.SeverityHigh, Status: models.FindingStatusOpen,
			Title:       "Vulnerable package: openssl 3.0.2",
			Description: "openssl 3.0.2 has 5 known vulnerability(ies), including CVE-2026-1001, CVE-2026-1002, CVE-2026-1003 (+2 more).",
			CVEIDs:      []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003", "CVE-2026-1004", "CVE-2026-1005"},
			Evidence:    map[string]any{"package": "openssl", "version": "3.0.2", "exposed": false},
			Remediation: "Update openssl",
		}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "pkg-cve-host", Mode: "local",
			Analysis: analyzer.AnalysisResult{
				Findings:      []models.Finding{finding},
				FindingCounts: analyzer.CountOpenFindings([]models.Finding{finding}),
			},
		})
		if len(brief.TopRisks) != 1 {
			t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
		}
		risk := brief.TopRisks[0]
		if risk.Summary != "openssl 3.0.2 has 5 known vulnerability(ies)." {
			t.Fatalf("summary = %q, want CVE listing stripped", risk.Summary)
		}
		wantSegment := "cves CVE-2026-1001, CVE-2026-1002, CVE-2026-1003 (+2 more)"
		if !strings.Contains(risk.Evidence, wantSegment) {
			t.Fatalf("evidence = %q, want %q", risk.Evidence, wantSegment)
		}
		var out bytes.Buffer
		RenderSecurityBrief(&out, brief, false)
		rendered := out.String()
		for _, id := range []string{"CVE-2026-1001", "CVE-2026-1002", "CVE-2026-1003"} {
			if got := strings.Count(rendered, id); got != 1 {
				t.Fatalf("%s appears %d times in rendered brief, want 1:\n%s", id, got, rendered)
			}
		}
		for _, id := range []string{"CVE-2026-1004", "CVE-2026-1005"} {
			if strings.Contains(rendered, id) {
				t.Fatalf("capped CVE %s leaked into rendered brief:\n%s", id, rendered)
			}
		}
		if strings.Count(rendered, "cves ") != 1 {
			t.Fatalf("cves segment listed more than once:\n%s", rendered)
		}
	})

	t.Run("standalone RuleToxicPublicService finding", func(t *testing.T) {
		finding := models.Finding{
			ID: "f-toxic", Fingerprint: "f-toxic", RuleID: analyzer.RuleToxicPublicService,
			Category: models.CategoryToxicCombo, Severity: models.SeverityCritical, Status: models.FindingStatusOpen,
			Title:       "Public service nginx has a high or critical vulnerability",
			Description: "nginx is reachable through public port 443 and has a known high or critical vulnerability (CVE-2026-2001, CVE-2026-2002).",
			CVEIDs:      []string{"CVE-2026-2001", "CVE-2026-2002"},
			Evidence:    map[string]any{"package": "nginx", "port": 443, "cve_ids": []string{"CVE-2026-2001", "CVE-2026-2002"}},
			Remediation: "Patch nginx", Port: 443, Service: "nginx",
		}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "toxic-cve-host", Mode: "local",
			Analysis: analyzer.AnalysisResult{
				Findings:      []models.Finding{finding},
				FindingCounts: analyzer.CountOpenFindings([]models.Finding{finding}),
			},
		})
		if len(brief.TopRisks) != 1 {
			t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
		}
		risk := brief.TopRisks[0]
		if risk.Summary != "nginx is reachable through public port 443 and has a known high or critical vulnerability." {
			t.Fatalf("summary = %q, want parenthesized CVE list stripped", risk.Summary)
		}
		if !strings.Contains(risk.Evidence, "cves CVE-2026-2001, CVE-2026-2002") {
			t.Fatalf("evidence = %q, want capped CVE listing once", risk.Evidence)
		}
		if strings.Contains(risk.Summary, "CVE-2026-") {
			t.Fatalf("summary still contains CVE IDs: %q", risk.Summary)
		}
		var out bytes.Buffer
		RenderSecurityBrief(&out, brief, false)
		rendered := out.String()
		for _, id := range []string{"CVE-2026-2001", "CVE-2026-2002"} {
			if got := strings.Count(rendered, id); got != 1 {
				t.Fatalf("%s appears %d times in rendered brief, want 1:\n%s", id, got, rendered)
			}
		}
		if strings.Contains(rendered, "(CVE-") {
			t.Fatalf("rendered brief retained parenthesized CVE list:\n%s", rendered)
		}
	})

	t.Run("standalone toxic finding with 4+ capped CVEs does not double list", func(t *testing.T) {
		finding := scanTestFinding("f-toxic-4", analyzer.RuleToxicPublicService, models.CategoryToxicCombo, models.SeverityCritical, "Public service nginx has a high or critical vulnerability")
		finding.Description = "nginx is reachable through public port 443 and has a known high or critical vulnerability (CVE-2026-2001, CVE-2026-2002, CVE-2026-2003 (+1 more))."
		finding.Service = "nginx"
		finding.Port = 443
		finding.CVEIDs = []string{"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003", "CVE-2026-2004"}
		finding.Evidence = map[string]any{"package": "nginx", "port": 443, "exposed": true}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "toxic-cve4-host", Mode: "local",
			Analysis: analyzer.AnalysisResult{
				Findings:      []models.Finding{finding},
				FindingCounts: analyzer.CountOpenFindings([]models.Finding{finding}),
			},
		})
		if len(brief.TopRisks) != 1 {
			t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
		}
		risk := brief.TopRisks[0]
		if risk.Summary != "nginx is reachable through public port 443 and has a known high or critical vulnerability." {
			t.Fatalf("summary = %q, want complete outer parenthesized CVE list stripped", risk.Summary)
		}
		if !strings.Contains(risk.Evidence, "cves CVE-2026-2001, CVE-2026-2002, CVE-2026-2003 (+1 more)") {
			t.Fatalf("evidence = %q, want capped CVE listing once", risk.Evidence)
		}
		var out bytes.Buffer
		RenderSecurityBrief(&out, brief, false)
		rendered := out.String()
		for _, id := range []string{"CVE-2026-2001", "CVE-2026-2002", "CVE-2026-2003"} {
			if got := strings.Count(rendered, id); got != 1 {
				t.Fatalf("%s appears %d times in rendered brief, want 1:\n%s", id, got, rendered)
			}
		}
		if strings.Contains(rendered, "CVE-2026-2004") || strings.Contains(rendered, "(CVE-") {
			t.Fatalf("rendered brief leaked capped or outer CVE text:\n%s", rendered)
		}
	})
}

func TestRunScanOfflineBundleLowSeverityKEVNotFiltered(t *testing.T) {
	dir := t.TempDir()
	bundlePath := filepath.Join(dir, "kev-low.json")
	bundleJSON := `{
  "generated_at": "2026-01-01T00:00:00Z",
  "advisories": [{
    "id": "CVE-2026-9001",
    "aliases": ["CVE-2026-9001"],
    "summary": "Low severity KEV test vulnerability",
    "severity": "low",
    "fixed_versions": ["3.0.2-0ubuntu1.1"],
    "affected_packages": [{
      "name": "openssl",
      "ecosystem": "Ubuntu:24.04",
      "introduced": "0",
      "fixed": "3.0.2-0ubuntu1.1"
    }],
    "source": "osv"
  }],
  "kev_cves": {"CVE-2026-9001": "2026-04-01"},
  "epss_scores": {"CVE-2026-9001": {"score": 0.91, "percentile": 0.99}}
}`
	if err := os.WriteFile(bundlePath, []byte(bundleJSON), 0o600); err != nil {
		t.Fatalf("write bundle: %v", err)
	}
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname: "kev-low-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
		},
		Packages: []models.PackageInfo{{
			Name: "openssl", Version: "3.0.2-0ubuntu1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}
	brief, err := runScan(context.Background(), scanOptions{
		Offline: true, BundlePath: bundlePath, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
	}, scanDeps{
		localOS: "linux",
		collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
			return facts
		},
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
		osvFactory: func(_ uint16, bundle *analyzer.OfflineBundle, _ bool, _ time.Duration) analyzer.OSVQuerier {
			if bundle == nil {
				t.Fatal("offline bundle scan passed nil bundle")
			}
			return bundle
		},
		now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("runScan offline bundle: %v", err)
	}
	var risk *BriefRisk
	for i := range brief.TopRisks {
		if brief.TopRisks[i].RuleID == analyzer.RuleCVEPackage && reflect.DeepEqual(brief.TopRisks[i].CVEIDs, []string{"CVE-2026-9001"}) {
			risk = &brief.TopRisks[i]
			break
		}
	}
	if risk == nil {
		t.Fatalf("low severity KEV finding filtered out: checks=%+v risks=%+v", brief.Checks, brief.TopRisks)
	}
	if risk.Severity != models.SeverityLow {
		t.Fatalf("risk severity = %q, want low", risk.Severity)
	}
	for _, want := range []string{"cves CVE-2026-9001", "kev", "epss 0.91"} {
		if !strings.Contains(risk.Evidence, want) {
			t.Fatalf("risk evidence = %q, missing %q", risk.Evidence, want)
		}
	}
	if brief.Checks.FilteredFindings != 0 {
		t.Fatalf("filtered findings = %d, want 0", brief.Checks.FilteredFindings)
	}
	var out bytes.Buffer
	RenderSecurityBrief(&out, brief, false)
	if got := strings.Count(out.String(), "CVE-2026-9001"); got != 1 {
		t.Fatalf("CVE-2026-9001 appears %d times in rendered brief, want 1:\n%s", got, out.String())
	}
}

func TestRunScanOfflineBundleEnrichmentLowersPostureScore(t *testing.T) {
	dir := t.TempDir()
	writeBundle := func(name, kev, epss string) string {
		path := filepath.Join(dir, name)
		body := `{
  "generated_at": "2026-01-01T00:00:00Z",
  "advisories": [{
    "id": "CVE-2026-9100",
    "aliases": ["CVE-2026-9100"],
    "summary": "High severity unfixed advisory",
    "severity": "high",
    "affected_packages": [{
      "name": "openssl",
      "ecosystem": "Ubuntu:24.04",
      "introduced": "0"
    }],
    "source": "osv"
  }],
  "kev_cves": ` + kev + `,
  "epss_scores": ` + epss + `
}`
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatalf("write bundle: %v", err)
		}
		return path
	}
	baselinePath := writeBundle("baseline.json", `{}`, `{}`)
	enrichedPath := writeBundle("enriched.json", `{"CVE-2026-9100": "2026-04-01"}`, `{"CVE-2026-9100": {"score": 0.94, "percentile": 0.99}}`)
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	facts := models.SnapshotFacts{
		Host: models.HostMetadata{
			Hostname: "posture-host", OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64",
		},
		Packages: []models.PackageInfo{{
			Name: "openssl", Version: "3.0.2-0ubuntu1", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg",
		}},
	}
	run := func(path string) SecurityBrief {
		t.Helper()
		brief, err := runScan(context.Background(), scanOptions{
			Offline: true, BundlePath: path, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12,
		}, scanDeps{
			localOS: "linux",
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts {
				return facts
			},
			collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
				t.Error("local scan must not invoke SSH collector")
				return models.SnapshotFacts{}, nil, nil
			},
			osvFactory: func(_ uint16, bundle *analyzer.OfflineBundle, _ bool, _ time.Duration) analyzer.OSVQuerier {
				return bundle
			},
			now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("runScan offline bundle: %v", err)
		}
		return brief
	}
	baseline, enriched := run(baselinePath), run(enrichedPath)
	if enriched.PostureScore >= baseline.PostureScore {
		t.Fatalf("posture score did not decrease: baseline=%d enriched=%d", baseline.PostureScore, enriched.PostureScore)
	}
	if baseline.Checks.ReachableRisk != 0 || enriched.Checks.ReachableRisk != 0 {
		t.Fatalf("reachable risk = %d/%d, want 0/0", baseline.Checks.ReachableRisk, enriched.Checks.ReachableRisk)
	}
	if len(baseline.TopRisks) != 1 || len(enriched.TopRisks) != 1 {
		t.Fatalf("risks = %d/%d, want 1/1", len(baseline.TopRisks), len(enriched.TopRisks))
	}
	if strings.Contains(baseline.TopRisks[0].Evidence, "kev") || strings.Contains(baseline.TopRisks[0].Evidence, "epss") {
		t.Fatalf("baseline evidence unexpectedly enriched: %q", baseline.TopRisks[0].Evidence)
	}
	for _, want := range []string{"kev", "epss 0.94"} {
		if !strings.Contains(enriched.TopRisks[0].Evidence, want) {
			t.Fatalf("enriched evidence = %q, missing %q", enriched.TopRisks[0].Evidence, want)
		}
	}
}

func TestSecurityBriefReachableRiskDoesNotDoubleCountCoveredFindings(t *testing.T) {
	covered := scanTestFinding("f-covered", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, "Vulnerable package covered by path")
	covered.CVEIDs = []string{"CVE-2026-3001"}
	covered.Evidence = map[string]any{"package": "openssl", "exposed": true, "cve_ids": []string{"CVE-2026-3001"}}
	covered.Reachability = &models.ReachabilityDecision{
		State: models.Reachable, HighestStage: models.ReachabilityStageExposed,
		Coverage: models.ReachabilityCoverageComplete, VerdictVersion: models.ReachabilityVerdictVersion,
	}
	standalone := scanTestFinding("f-standalone", analyzer.RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, "Standalone reachable finding")
	standalone.Reachability = &models.ReachabilityDecision{
		State: models.Reachable, HighestStage: models.ReachabilityStageExposed,
		Coverage: models.ReachabilityCoverageComplete, VerdictVersion: models.ReachabilityVerdictVersion,
	}
	findings := []models.Finding{covered, standalone}
	brief := BuildSecurityBrief(SecurityBriefInput{
		Hostname: "double-count-host", Mode: "local",
		Analysis: analyzer.AnalysisResult{Findings: findings, FindingCounts: analyzer.CountOpenFindings(findings)},
		Explanation: models.HostRiskExplanation{
			Hostname: "double-count-host",
			AttackPaths: []models.AttackPath{{
				Severity: models.SeverityCritical, Score: 90, Title: "Internet-exposed package",
				Summary: "package is exposed", BlastRadius: "blast", FindingIDs: []string{"f-covered"},
				Reachability: &models.ReachabilityDecision{
					State: models.Reachable, HighestStage: models.ReachabilityStageExposed,
					Coverage: models.ReachabilityCoverageComplete, VerdictVersion: models.ReachabilityVerdictVersion,
				},
			}},
		},
	})
	if brief.TotalRisks != 2 || brief.Checks.TotalFindings != 2 {
		t.Fatalf("total risks/findings = %d/%d, want 2/2", brief.TotalRisks, brief.Checks.TotalFindings)
	}
	if brief.Checks.ReachableRisk != 2 {
		t.Fatalf("reachable risk = %d, want 2 without double-counting covered finding", brief.Checks.ReachableRisk)
	}
}

func TestSecurityBriefStandaloneLibraryLinkedUsesObservedListener(t *testing.T) {
	cases := []struct {
		name     string
		ruleID   string
		category models.FindingCategory
		title    string
		evidence map[string]any
		wantPort string
	}{
		{
			name:     "standalone package cve prefers listener",
			ruleID:   analyzer.RuleCVEPackage,
			category: models.CategoryCVE,
			title:    "Vulnerable package: openssl 3.0.13",
			evidence: map[string]any{
				"package":          "openssl",
				"version":          "3.0.13",
				"port":             443,
				"exposure_linkage": "loaded_library",
				"listener":         "nginx",
				"process":          "nginx-worker",
				"exposed":          true,
			},
			wantPort: "port 443 (nginx)",
		},
		{
			name:     "standalone toxic service falls back to process",
			ruleID:   analyzer.RuleToxicPublicService,
			category: models.CategoryToxicCombo,
			title:    "Network-exposed service nginx loads vulnerable package openssl",
			evidence: map[string]any{
				"package":          "openssl",
				"version":          "3.0.13",
				"port":             443,
				"exposure_linkage": "loaded_library",
				"process":          "nginx",
				"exposed":          true,
			},
			wantPort: "port 443 (nginx)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := scanTestFinding("f-lib", tc.ruleID, tc.category, models.SeverityHigh, tc.title)
			f.Service = "openssl"
			f.Port = 443
			f.CVEIDs = []string{"CVE-2026-4100"}
			f.Evidence = tc.evidence
			brief := BuildSecurityBrief(SecurityBriefInput{
				Hostname: "lib-host", Mode: "local",
				Analysis: analyzer.AnalysisResult{Findings: []models.Finding{f}, FindingCounts: analyzer.CountOpenFindings([]models.Finding{f})},
			})
			if len(brief.TopRisks) != 1 {
				t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
			}
			risk := brief.TopRisks[0]
			if risk.Service != "openssl" {
				t.Fatalf("risk service = %q, want openssl preserved", risk.Service)
			}
			var out bytes.Buffer
			RenderSecurityBrief(&out, brief, false)
			rendered := out.String()
			for _, want := range []string{tc.wantPort, "package openssl 3.0.13"} {
				if !strings.Contains(rendered, want) {
					t.Fatalf("rendered brief missing %q:\n%s", want, rendered)
				}
			}
			if strings.Contains(rendered, "port 443 (openssl)") {
				t.Fatalf("rendered brief misidentified library as listener:\n%s", rendered)
			}
		})
	}
}
