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
	"slices"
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

const scanTestMachineID = "0123456789abcdef0123456789abcdef"

func scanTestBaselineTime() time.Time {
	return time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
}

func scanTestReports(now time.Time, extra ...string) map[string]models.CollectorReport {
	names := append([]string{"packages", "ports", "firewall", "ssh"}, extra...)
	reports := make(map[string]models.CollectorReport, len(names))
	collected := now.Add(-time.Minute)
	for _, name := range names {
		rep := models.CollectorReport{
			Status:          models.CollectorStatusComplete,
			Authoritative:   true,
			CoverageVersion: models.CurrentCoverageVersion,
			StartedAt:       collected.Add(-time.Second),
			CollectedAt:     collected,
		}
		if name == "ports" {
			complete := true
			rep.PortsCompleteFamilies = &complete
		}
		reports[name] = rep
	}
	return reports
}

func scanTestBaselineFacts(now time.Time, hostname string, extra ...string) models.SnapshotFacts {
	return models.SnapshotFacts{
		Host:             models.HostMetadata{Hostname: hostname, OS: "linux", Distro: "ubuntu", DistroVersion: "24.04", Arch: "amd64"},
		Ports:            []models.ListeningSocket{},
		Firewall:         models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: "deny", Rules: []models.FirewallRule{}},
		SSH:              models.SSHConfig{Present: true, EffectiveObserved: true, Port: 22, PermitRootLogin: "no", PasswordAuthentication: "no"},
		Docker:           models.DockerPosture{Available: true, Containers: []models.DockerContainer{}},
		CollectorReports: scanTestReports(now, extra...),
	}
}

func scanTestBaselinePolicy(live bool, bundle *analyzer.OfflineBundle) models.Policy {
	return models.Policy{EnableOSV: live || bundle != nil, CertWarnDays: 30, CertHighDays: 7, ComplianceBaseline: models.BaselineStandard}
}

func scanTestAdvisoryEval(live bool, sources []string, outcomes ...analyzer.OSVPackageAdvisoryOutcome) baselineAdvisoryEvaluation {
	ev := baselineAdvisoryEvaluation{Called: true, Out: map[string][]analyzer.Vulnerability{}, Report: analyzer.OSVBatchReport{}}
	ev.Report.OSVEvaluated = live
	ev.Report.BundleEvaluated = baselineSourceNamesContains(sources, "offline_bundle")
	for _, outcome := range outcomes {
		ev.Report.PerPackage = append(ev.Report.PerPackage, outcome)
		key := outcome.Name + "@" + outcome.Version
		for _, vuln := range outcome.Vulns {
			ev.Out[key] = baselineMergeVulns(ev.Out[key], []analyzer.Vulnerability{vuln})
		}
	}
	return ev
}

func scanTestBuildBaseline(t *testing.T, now time.Time, facts models.SnapshotFacts, findings []models.Finding, sources []string, live bool, bundle *analyzer.OfflineBundle, ev baselineAdvisoryEvaluation) models.ScanBaseline {
	t.Helper()
	res := buildScanBaseline(scanBaselineBuildInput{
		Now: now, Mode: "local", HostID: "scan-host", ObservedHostname: facts.Host.Hostname, MachineIDRaw: scanTestMachineID,
		Facts: facts, Findings: findings, Policy: scanTestBaselinePolicy(live, bundle), Advisory: ev,
		Bundle: bundle, SourceNames: sources, LiveOSV: live,
	})
	if res.IssueReason != "" {
		t.Fatalf("build baseline issue = %q", res.IssueReason)
	}
	return res.Baseline
}

func scanTestBaselineFinding(fp, rule string, category models.FindingCategory, severity models.Severity, port int, evidence map[string]any, cves ...string) models.Finding {
	if evidence == nil {
		evidence = map[string]any{}
	}
	return models.Finding{
		Fingerprint: fp, RuleID: rule, Category: category, Severity: severity,
		Status: models.FindingStatusOpen, Title: rule + " finding", Evidence: evidence,
		Port: port, CVEIDs: append([]string(nil), cves...),
	}
}

func scanTestOSVOutcome(pkg models.PackageInfo, vulns ...analyzer.Vulnerability) analyzer.OSVPackageAdvisoryOutcome {
	return analyzer.OSVPackageAdvisoryOutcome{
		Name: pkg.Name, Version: pkg.Version, Arch: pkg.Arch, Ecosystem: baselineOSVEcosystem(pkg), Vulns: vulns,
	}
}

func scanTestRunLocalScan(t *testing.T, now time.Time, facts models.SnapshotFacts, opts scanOptions, osv analyzer.OSVQuerier, machineID string) (SecurityBrief, error) {
	t.Helper()
	if osv == nil {
		osv = &scanTestEmptyOSV{}
	}
	deps := scanDeps{
		localOS:       "linux",
		collectLocal:  func(context.Context, collectors.Options) models.SnapshotFacts { return facts },
		osvFactory:    func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier { return osv },
		readMachineID: func() string { return machineID },
		now:           func() time.Time { return now },
		collectSSH: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			t.Error("local scan must not invoke SSH collector")
			return models.SnapshotFacts{}, nil, nil
		},
	}
	if opts.Offline == false && opts.BundlePath == "" && opts.Timeout == 0 {
		// Caller controls offline; no implicit changes.
	}
	return runScan(context.Background(), opts, deps)
}

type scanTestEmptyOSV struct{}

func (scanTestEmptyOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return map[string][]analyzer.Vulnerability{}, nil
}

type scanTestReporterOSV struct {
	out    map[string][]analyzer.Vulnerability
	report analyzer.OSVBatchReport
	err    error
}

func (f *scanTestReporterOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return f.out, f.err
}

func (f *scanTestReporterOSV) QueryBatchReport(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, analyzer.OSVBatchReport, error) {
	report := f.report
	if f.report.DetailsTruncated == false && f.report.DetailFetchFailed == false && f.report.UnconsumedPagination == false {
		report.PackageKeyCollision = f.report.PackageKeyCollision
	}
	return f.out, report, f.err
}

type scanTestPlainOSV struct {
	out map[string][]analyzer.Vulnerability
	err error
}

func (f *scanTestPlainOSV) QueryBatch(context.Context, []models.PackageInfo) (map[string][]analyzer.Vulnerability, error) {
	return f.out, f.err
}

func TestScanBaselineAnchoredFileReadWriteSecurity(t *testing.T) {
	t.Run("path validation", func(t *testing.T) {
		invalid := []string{"", "   ", "a\x00b", "a\nb", ".", "..", "dir/", "dir/..", "dir/."}
		for _, p := range invalid {
			if err := validateScanBaselinePath(p); err == nil {
				t.Errorf("validateScanBaselinePath(%q) = nil, want error", p)
			}
		}
		if err := validateScanBaselinePath("dir/baseline.json"); err != nil {
			t.Fatalf("valid path rejected: %v", err)
		}
	})

	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	absentRaw, present, err := readScanBaselineFile(path)
	if err != nil || present || absentRaw != nil {
		t.Fatalf("absent read = %v/%v/%v, want nil/false/nil", absentRaw, present, err)
	}
	payload := []byte(`{"ok":true}`)
	if err := writeScanBaselineFile(path, payload, nil); err != nil {
		t.Fatalf("write baseline: %v", err)
	}
	got, present, err := readScanBaselineFile(path)
	if err != nil || !present || !bytes.Equal(got, payload) {
		t.Fatalf("read baseline = %q/%v/%v", got, present, err)
	}

	if runtime.GOOS != "windows" {
		t.Run("symlinks rejected", func(t *testing.T) {
			sd := t.TempDir()
			target := filepath.Join(sd, "target.json")
			if err := os.WriteFile(target, payload, 0o600); err != nil {
				t.Fatalf("write target: %v", err)
			}
			for name, link := range map[string]string{
				"in-dir":   filepath.Join(sd, "in-dir.json"),
				"dangling": filepath.Join(sd, "dangling.json"),
				"external": filepath.Join(t.TempDir(), "external.json"),
			} {
				linkTarget := "target.json"
				if name == "dangling" {
					linkTarget = "missing.json"
				} else if name == "external" {
					linkTarget = target
				}
				if err := os.Symlink(linkTarget, link); err != nil {
					t.Skipf("symlink unavailable: %v", err)
				}
				if _, _, err := readScanBaselineFile(link); err == nil {
					t.Fatalf("%s symlink read succeeded", name)
				}
				if err := writeScanBaselineFile(link, payload, nil); err == nil {
					t.Fatalf("%s symlink write succeeded", name)
				}
			}
			content, err := os.ReadFile(target)
			if err != nil || !bytes.Equal(content, payload) {
				t.Fatalf("symlink write modified target: %q %v", content, err)
			}
		})
		t.Run("fifo nonblocking rejection", func(t *testing.T) {
			fd := t.TempDir()
			fifo := filepath.Join(fd, "fifo.json")
			if err := exec.Command("mkfifo", fifo).Run(); err != nil {
				t.Skipf("mkfifo unavailable: %v", err)
			}
			done := make(chan error, 1)
			go func() {
				_, _, err := readScanBaselineFile(fifo)
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("fifo read succeeded")
				}
			case <-time.After(2 * time.Second):
				t.Fatal("fifo read blocked")
			}
			if err := writeScanBaselineFile(fifo, payload, nil); err == nil {
				t.Fatal("fifo write succeeded")
			}
		})
	}

	t.Run("size bounds and temp cleanup", func(t *testing.T) {
		bd := t.TempDir()
		bp := filepath.Join(bd, "baseline.json")
		tooBig := bytes.Repeat([]byte("x"), maxScanBaselineBytes+1)
		if err := writeScanBaselineFile(bp, tooBig, nil); err == nil {
			t.Fatal("oversized write succeeded")
		}
		entries, err := os.ReadDir(bd)
		if err != nil || len(entries) != 0 {
			t.Fatalf("oversized write mutated directory: entries=%v err=%v", entries, err)
		}
		if f, err := os.Create(bp); err != nil {
			t.Fatalf("create sparse file: %v", err)
		} else {
			if err := f.Truncate(maxScanBaselineBytes + 1); err != nil {
				t.Fatalf("truncate: %v", err)
			}
			_ = f.Close()
		}
		if _, _, err := readScanBaselineFile(bp); err == nil {
			t.Fatal("oversized read succeeded")
		}
		if err := os.Remove(bp); err != nil {
			t.Fatalf("remove sparse: %v", err)
		}
		refuse := errors.New("refused overwrite")
		if err := writeScanBaselineFile(bp, payload, nil); err != nil {
			t.Fatalf("seed write: %v", err)
		}
		if err := writeScanBaselineFile(bp, []byte(`{"new":true}`), func([]byte) error { return refuse }); !errors.Is(err, refuse) {
			t.Fatalf("validateExisting error = %v, want refusal", err)
		}
		got, _, err := readScanBaselineFile(bp)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("refused overwrite changed file: %q %v", got, err)
		}
	})
}

func TestScanBaselineHostIdentityAndSSHProvenance(t *testing.T) {
	if got := normalizeAndHashMachineID("0123456789abcdef0123456789abcdef"); !isLowerHexSHA256(got) || strings.Contains(got, "0123456789") {
		t.Fatalf("machine id hash = %q", got)
	}
	if a, b := normalizeAndHashMachineID("01234567-89ab-cdef-0123-456789abcdef"), normalizeAndHashMachineID("0123456789abcdef0123456789abcdef"); a == "" || a != b {
		t.Fatalf("uuid and 32-hex machine ids must hash identically: %q %q", a, b)
	}
	for _, bad := range []string{"", "not-a-machine-id", "00000000000000000000000000000000", "ffffffffffffffffffffffffffffffff", "00000000-0000-0000-0000-000000000000", "deadbeef"} {
		if got := normalizeAndHashMachineID(bad); got != "" {
			t.Errorf("normalizeAndHashMachineID(%q) = %q, want empty", bad, got)
		}
	}
	for _, bad := range []string{"", "localhost", "LOCALHOST", "localhost.localdomain", "unknown", "user@host"} {
		if validObservedHostname(bad) {
			t.Errorf("validObservedHostname(%q) = true, want false", bad)
		}
	}
	if !validObservedHostname("web-01.prod.example") {
		t.Fatal("valid hostname rejected")
	}
	if got := canonicalSSHEndpoint("ubuntu@Web-01.Example", 2222); got != "web-01.example:2222" {
		t.Fatalf("canonical endpoint = %q", got)
	}
	if strings.Contains(canonicalSSHEndpoint("root@host", 22), "@") {
		t.Fatal("canonical endpoint retained user")
	}
	baseBinding := models.ScanBaselineHostBinding{Mode: "local", HostID: "scan-host", Hostname: "web-01", OS: "linux", Arch: "amd64"}
	baseBinding.IdentitySource = deriveBaselineIdentitySource(baseBinding)
	if baseBinding.IdentitySource != "none" {
		t.Fatalf("identity source without machine id = %q, want none", baseBinding.IdentitySource)
	}
	baseBinding.MachineIDHash = normalizeAndHashMachineID(scanTestMachineID)
	baseBinding.IdentitySource = deriveBaselineIdentitySource(baseBinding)
	if baseBinding.IdentitySource != "machine_id" {
		t.Fatalf("identity source with machine id = %q", baseBinding.IdentitySource)
	}
	sshBinding := models.ScanBaselineHostBinding{Mode: "ssh", Endpoint: "web.example:22", Hostname: "web-01", OS: "linux", Arch: "amd64"}
	if got := deriveBaselineIdentitySource(sshBinding); got != "ssh_endpoint" {
		t.Fatalf("ssh identity source = %q", got)
	}

	t.Run("agent and fallback machine id extraction", func(t *testing.T) {
		agentRaw := "===VF_MACHINE_ID===\n" + scanTestMachineID + "\n===VF_AGENT_JSON===\n" + `{"host":{"hostname":"agent-host","os":"linux","arch":"amd64"},"collector_reports":{"packages":{"status":"complete","authoritative":true}}}`
		facts, _, identity, err := parseRemoteScanOutputWithIdentity([]byte(agentRaw), "ubuntu@fallback.example")
		if err != nil {
			t.Fatalf("parse agent identity: %v", err)
		}
		if facts.Host.Hostname != "agent-host" || identity.ObservedHostname != "agent-host" || identity.MachineIDRaw != scanTestMachineID {
			t.Fatalf("agent identity = %+v facts.host=%+v", identity, facts.Host)
		}
		fallbackRaw := strings.Join([]string{
			"===VF_FALLBACK===",
			"===VF_SECTION:HOST===",
			"os=Linux",
			"arch=x86_64",
			"hostname=fallback-host",
			"===VF_SECTION:MACHINE_ID===",
			scanTestMachineID,
			"===VF_SECTION:PORTS===",
			`tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:(("sshd",pid=1,fd=3))`,
		}, "\n")
		facts, _, identity, err = parseRemoteScanOutputWithIdentity([]byte(fallbackRaw), "ubuntu@fallback.example")
		if err != nil {
			t.Fatalf("parse fallback identity: %v", err)
		}
		if facts.Host.Hostname != "fallback-host" || identity.ObservedHostname != "fallback-host" || identity.MachineIDRaw != scanTestMachineID {
			t.Fatalf("fallback identity = %+v facts.host=%+v", identity, facts.Host)
		}
		missingHost := "===VF_FALLBACK===\n===VF_SECTION:HOST===\nos=Linux\narch=x86_64\n"
		facts, _, identity, err = parseRemoteScanOutputWithIdentity([]byte(missingHost), "ubuntu@fallback.example")
		if err != nil {
			t.Fatalf("parse missing host: %v", err)
		}
		if facts.Host.Hostname != "fallback.example" || identity.ObservedHostname != "" {
			t.Fatalf("fallback target substitution leaked into observed identity: facts=%+v identity=%+v", facts.Host, identity)
		}
		script := buildRemoteScanScriptWithOptions(false, true)
		if !strings.Contains(script, "===VF_MACHINE_ID===") || !strings.Contains(script, "===VF_SECTION:MACHINE_ID===") {
			t.Fatal("remote scan script with machine-id missing markers")
		}
		defaultScript := buildRemoteScanScript(false)
		if strings.Contains(defaultScript, "===VF_MACHINE_ID===") || strings.Contains(defaultScript, "/etc/machine-id") {
			t.Fatal("default remote scan script must not read machine-id")
		}
	})

	t.Run("legacy ssh collector fails closed on identity", func(t *testing.T) {
		now := scanTestBaselineTime()
		facts := scanTestBaselineFacts(now, "legacy-host")
		var out, errOut bytes.Buffer
		app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
		baselineDir := t.TempDir()
		baselinePath := filepath.Join(baselineDir, "baseline.json")
		deps := scanDeps{
			collectSSHWithIdentity: func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, remoteHostIdentity, error) {
				return facts, nil, remoteHostIdentity{ObservedHostname: "legacy-host", MachineIDRaw: scanTestMachineID}, nil
			},
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				return &scanTestEmptyOSV{}
			},
			now: func() time.Time { return now },
		}
		code := app.cmdScanWithDeps([]string{"--offline", "--write-baseline", baselinePath, "ubuntu@legacy-host"}, globalFlags{}, deps)
		if code != 0 {
			t.Fatalf("write baseline exit=%d stderr=%s", code, errOut.String())
		}
		deps.collectSSH = func(context.Context, scanSSHOptions) (models.SnapshotFacts, []string, error) {
			return facts, nil, nil
		}
		deps.collectSSHWithIdentity = nil
		out.Reset()
		errOut.Reset()
		code = app.cmdScanWithDeps([]string{"--offline", "--baseline", baselinePath, "ubuntu@legacy-host"}, globalFlags{JSON: true}, deps)
		if code != 0 {
			t.Fatalf("legacy baseline scan exit=%d stderr=%s", code, errOut.String())
		}
		var brief SecurityBrief
		if err := json.Unmarshal(out.Bytes(), &brief); err != nil {
			t.Fatalf("decode legacy brief: %v", err)
		}
		if brief.Baseline == nil || brief.Baseline.History != models.BaselineHistoryUnknown || brief.Baseline.HistoryReason != "host_identity_unverified" {
			t.Fatalf("legacy ssh baseline = %+v, want host_identity_unverified", brief.Baseline)
		}
	})
}

func TestScanBaselineAdvisoryFailureMapping(t *testing.T) {
	now := scanTestBaselineTime()
	facts := scanTestBaselineFacts(now, "adv-map-host")
	pkg := models.PackageInfo{Name: "openssl", Version: "3.0.2", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	facts.Packages = []models.PackageInfo{pkg}
	baseCfg := baselineAdvisoryConfig{Bundle: &analyzer.OfflineBundle{}, SourceNames: []string{"offline_bundle", "osv"}, LiveOSV: true}
	baseEval := baselineAdvisoryEvaluation{Called: true, Report: analyzer.OSVBatchReport{BundleEvaluated: true, OSVEvaluated: true}}
	cases := []struct {
		name   string
		mutate func(*baselineAdvisoryEvaluation)
		want   string
	}{
		{"bundle not evaluated", func(e *baselineAdvisoryEvaluation) { e.Report.BundleEvaluated = false }, "bundle_not_evaluated"},
		{"osv not evaluated", func(e *baselineAdvisoryEvaluation) { e.Report.OSVEvaluated = false }, "osv_not_evaluated"},
		{"not executed", func(e *baselineAdvisoryEvaluation) { e.Called = false }, "advisory_evaluation_not_executed"},
		{"bundle error", func(e *baselineAdvisoryEvaluation) { e.Report.BundleErr = errors.New("raw bundle secret") }, "bundle_evaluation_failed"},
		{"bundle expired", func(e *baselineAdvisoryEvaluation) { e.Report.BundleExpired = true }, "bundle_expired"},
		{"osv error", func(e *baselineAdvisoryEvaluation) { e.Report.OSVErr = errors.New("raw osv secret") }, "osv_lookup_failed"},
		{"filtered", func(e *baselineAdvisoryEvaluation) { e.Report.FilteredPackageCount = 1 }, "filtered_or_unqueried_packages"},
		{"skipped", func(e *baselineAdvisoryEvaluation) { e.Report.SkippedQueryCount = 1 }, "skipped_advisory_queries"},
		{"pagination", func(e *baselineAdvisoryEvaluation) { e.Report.UnconsumedPagination = true }, "advisory_pagination_incomplete"},
		{"details truncated", func(e *baselineAdvisoryEvaluation) { e.Report.DetailsTruncated = true }, "advisory_details_incomplete"},
		{"detail fetch failed", func(e *baselineAdvisoryEvaluation) { e.Report.DetailFetchFailed = true }, "advisory_detail_fetch_failed"},
		{"collision", func(e *baselineAdvisoryEvaluation) { e.Report.PackageKeyCollision = true }, "package_key_collision"},
		{"partial record", func(e *baselineAdvisoryEvaluation) {
			e.Report.PerPackage = []analyzer.OSVPackageAdvisoryOutcome{{Name: "openssl", Version: "3.0.2", Vulns: []analyzer.Vulnerability{{ID: "CVE-2026-0001", FixUnknown: true, Severity: models.SeverityHigh}}}}
		}, "advisory_partial_record"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ev := baseEval
			ev.Report.PerPackage = nil
			ev.Out = nil
			tc.mutate(&ev)
			if got := advisoryIncompleteReason(ev, facts, baseCfg); got != tc.want {
				t.Fatalf("reason = %q, want %q", got, tc.want)
			}
			history := buildScanBaselineAdvisoryHistory(facts, models.Policy{}, ev, baseCfg)
			if history.Status != models.BaselineAdvisoryIncomplete || history.Reason != tc.want {
				t.Fatalf("history = %+v, want incomplete/%s", history, tc.want)
			}
			for _, src := range history.Sources {
				if strings.Contains(src.Reason, "raw ") {
					t.Fatalf("source leaked raw error: %+v", src)
				}
			}
		})
	}
	if got := advisoryIncompleteReason(baseEval, facts, baseCfg); got != "" {
		t.Fatalf("complete evaluation reason = %q", got)
	}
}

func scanTestBoolPtr(v bool) *bool { return &v }

func TestScanBaselineStrictParsingAndStructure(t *testing.T) {
	now := scanTestBaselineTime()
	hostPkg := models.PackageInfo{Name: "openssl", Version: "3.0.2", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	containerPkg := models.ContainerPackageInfo{ContainerID: "c1", ContainerName: "web", Image: "alpine:3.20", Name: "busybox", Version: "1.36", Arch: "x86_64", Ecosystem: "Alpine:v3.20", Manager: "apk"}
	facts := scanTestBaselineFacts(now, "struct-host", "docker", "tls", "container_packages", "loaded_libraries", "compliance")
	facts.Packages = []models.PackageInfo{hostPkg}
	facts.Ports = []models.ListeningSocket{
		{Protocol: "tcp", Port: 22, BindAddress: "0.0.0.0", Process: "sshd", Public: true},
		{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", Public: true},
	}
	facts.Docker.Containers = []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx:latest", State: "running", Privileged: true}}
	facts.ContainerPackages = []models.ContainerPackageInfo{containerPkg}
	facts.TLSCerts = []models.TLSCertInfo{{Source: "nginx", Target: "example.com:443", DaysRemaining: 30}}
	vuln := analyzer.Vulnerability{ID: "CVE-2026-0001", Summary: "test vulnerability", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-0001"}}
	ev := scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vuln))
	base := scanTestBuildBaseline(t, now, facts, nil, []string{"osv"}, true, nil, ev)
	if err := validateScanBaselineStructure(base); err != nil {
		t.Fatalf("base structure invalid: %v", err)
	}
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal base: %v", err)
	}
	if _, err := parseScanBaselineJSON(raw); err != nil {
		t.Fatalf("parse valid baseline: %v", err)
	}

	containerRecord := models.ScanBaselineAdvisoryRecord{
		ID: "CVE-2026-0002", Aliases: []string{"CVE-2026-0002"}, Package: "busybox", Version: "1.36",
		Arch: "x86_64", Ecosystem: "Alpine:v3.20", ContainerID: "c1", ContainerName: "web", Severity: "high",
	}
	withContainerRecord := func(b models.ScanBaseline) models.ScanBaseline {
		b.AdvisoryHistory.KnownAdvisories = append(append([]models.ScanBaselineAdvisoryRecord{}, b.AdvisoryHistory.KnownAdvisories...), containerRecord)
		return b
	}
	bf := func(fp, rule string, cat models.FindingCategory, sev models.Severity, port int, evidence map[string]any, cves ...string) models.ScanBaselineFinding {
		finding := scanTestBaselineFinding(fp, rule, cat, sev, port, evidence, cves...)
		converted, issue := convertScanBaselineFindings(facts, []models.Finding{finding})
		if issue != "" || len(converted) != 1 {
			t.Fatalf("convert %s issue=%q len=%d", fp, issue, len(converted))
		}
		return converted[0]
	}
	hostCVE := bf("fp-host-cve", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
		map[string]any{"package": "openssl", "version": "3.0.2", "arch": "amd64", "ecosystem": "Ubuntu:24.04", "exposed": false}, "CVE-2026-0001")
	containerCVE := bf("fp-container-cve", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
		map[string]any{"package": "busybox", "version": "1.36", "arch": "x86_64", "ecosystem": "Alpine:v3.20", "container_id": "c1", "container": "web"}, "CVE-2026-0002")
	exposure := bf("fp-exposure", analyzer.RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, 443,
		map[string]any{"protocol": "tcp", "port": 443}, nil...)
	toxicSSH := bf("fp-toxic-ssh", analyzer.RuleToxicPublicSSH, models.CategoryToxicCombo, models.SeverityCritical, 22,
		map[string]any{"protocol": "tcp", "port": 22})
	tlsTarget := bf("fp-tls", analyzer.RuleTLSSelfSigned, models.CategoryTLS, models.SeverityLow, 0,
		map[string]any{"target": "example.com:443"})
	dockerFinding := bf("fp-docker", analyzer.RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, 0,
		map[string]any{"container_id": "c1", "container": "web", "image": "nginx:latest"})

	validCases := []struct {
		name     string
		baseline models.ScanBaseline
	}{
		{"host cve", func() models.ScanBaseline { b := base; b.Findings = []models.ScanBaselineFinding{hostCVE}; return b }()},
		{"container cve", func() models.ScanBaseline {
			b := withContainerRecord(base)
			b.Findings = []models.ScanBaselineFinding{containerCVE}
			return b
		}()},
		{"exposure", func() models.ScanBaseline { b := base; b.Findings = []models.ScanBaselineFinding{exposure}; return b }()},
		{"toxic ssh", func() models.ScanBaseline { b := base; b.Findings = []models.ScanBaselineFinding{toxicSSH}; return b }()},
		{"tls target", func() models.ScanBaseline { b := base; b.Findings = []models.ScanBaselineFinding{tlsTarget}; return b }()},
		{"docker", func() models.ScanBaseline {
			b := base
			b.Findings = []models.ScanBaselineFinding{dockerFinding}
			return b
		}()},
	}
	for _, tc := range validCases {
		if err := validateScanBaselineStructure(tc.baseline); err != nil {
			t.Errorf("valid %s rejected: %v", tc.name, err)
		}
	}

	mutate := func(fn func(*models.ScanBaseline)) models.ScanBaseline {
		b := base
		b.Inventory.Packages = append([]models.ScanBaselinePackage{}, base.Inventory.Packages...)
		b.Inventory.ContainerPackages = append([]models.ScanBaselineContainerPackage{}, base.Inventory.ContainerPackages...)
		b.Inventory.Ports = append([]models.ScanBaselinePort{}, base.Inventory.Ports...)
		b.Inventory.Containers = append([]models.ScanBaselineContainer{}, base.Inventory.Containers...)
		b.Inventory.Services = append([]models.ScanBaselineService{}, base.Inventory.Services...)
		b.Inventory.TLSTargets = append([]string{}, base.Inventory.TLSTargets...)
		b.AdvisoryHistory.KnownAdvisories = append([]models.ScanBaselineAdvisoryRecord{}, base.AdvisoryHistory.KnownAdvisories...)
		b.Findings = append([]models.ScanBaselineFinding{}, base.Findings...)
		fn(&b)
		return b
	}
	invalidCases := []struct {
		name string
		b    models.ScanBaseline
	}{
		{"host cve missing ecosystem", mutate(func(b *models.ScanBaseline) {
			f := hostCVE
			f.Ecosystem = ""
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"host cve unknown advisory", mutate(func(b *models.ScanBaseline) {
			f := hostCVE
			f.CVEIDs = []string{"CVE-2026-9999"}
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"host cve missing package", mutate(func(b *models.ScanBaseline) {
			f := hostCVE
			f.Version = "9.9.9"
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"container cve missing known record", mutate(func(b *models.ScanBaseline) { b.Findings = []models.ScanBaselineFinding{containerCVE} })},
		{"exposure bad port", mutate(func(b *models.ScanBaseline) { f := exposure; f.Port = 0; b.Findings = []models.ScanBaselineFinding{f} })},
		{"exposure wrong protocol", mutate(func(b *models.ScanBaseline) {
			f := exposure
			f.Protocol = "udp"
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"toxic ssh udp protocol", mutate(func(b *models.ScanBaseline) {
			f := toxicSSH
			f.Protocol = "udp"
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"toxic ssh no tcp socket", mutate(func(b *models.ScanBaseline) {
			for i := range b.Inventory.Ports {
				if b.Inventory.Ports[i].Port == 22 {
					b.Inventory.Ports[i].Protocol = "udp"
				}
			}
			b.Findings = []models.ScanBaselineFinding{toxicSSH}
		})},
		{"tls negative port", mutate(func(b *models.ScanBaseline) {
			f := tlsTarget
			f.Port = -1
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"tls missing target", mutate(func(b *models.ScanBaseline) {
			f := tlsTarget
			f.Target = ""
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"tls unknown target", mutate(func(b *models.ScanBaseline) {
			f := tlsTarget
			f.Target = "missing.example:443"
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"tls port unknown", mutate(func(b *models.ScanBaseline) {
			f := tlsTarget
			f.Port, f.Protocol = 8443, "tcp"
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"docker missing container", mutate(func(b *models.ScanBaseline) {
			f := dockerFinding
			f.ContainerID, f.ContainerName = "", ""
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"docker unknown container", mutate(func(b *models.ScanBaseline) {
			f := dockerFinding
			f.ContainerID, f.ContainerName = "c9", "missing"
			b.Findings = []models.ScanBaselineFinding{f}
		})},
		{"known advisory mismatch", mutate(func(b *models.ScanBaseline) {
			b.AdvisoryHistory.KnownAdvisories = append(b.AdvisoryHistory.KnownAdvisories, models.ScanBaselineAdvisoryRecord{ID: "X", Package: "missing"})
		})},
		{"package missing version", mutate(func(b *models.ScanBaseline) { b.Inventory.Packages[0].Version = "" })},
		{"container package missing container", mutate(func(b *models.ScanBaseline) {
			b.Inventory.ContainerPackages[0].ContainerID, b.Inventory.ContainerPackages[0].ContainerName = "", ""
		})},
		{"port zero", mutate(func(b *models.ScanBaseline) { b.Inventory.Ports[0].Port = 0 })},
		{"container missing image", mutate(func(b *models.ScanBaseline) { b.Inventory.Containers[0].Image = "" })},
		{"service empty", mutate(func(b *models.ScanBaseline) {
			b.Inventory.Services = append(b.Inventory.Services, models.ScanBaselineService{Unit: " "})
		})},
		{"tls target blank", mutate(func(b *models.ScanBaseline) { b.Inventory.TLSTargets = append(b.Inventory.TLSTargets, " ") })},
		{"finding missing collectors", mutate(func(b *models.ScanBaseline) {
			f := hostCVE
			f.RequiredCollectors = nil
			b.Findings = []models.ScanBaselineFinding{f}
		})},
	}
	for _, tc := range invalidCases {
		if err := validateScanBaselineStructure(tc.b); err == nil {
			t.Errorf("invalid %s accepted", tc.name)
		}
	}

	t.Run("raw json strictness", func(t *testing.T) {
		top := map[string]any{}
		if err := json.Unmarshal(raw, &top); err != nil {
			t.Fatalf("unmarshal raw map: %v", err)
		}
		marshal := func(v any) []byte {
			b, err := json.Marshal(v)
			if err != nil {
				t.Fatalf("marshal mutation: %v", err)
			}
			return b
		}
		cloneTop := func() map[string]any {
			var out map[string]any
			_ = json.Unmarshal(raw, &out)
			return out
		}
		if _, err := parseScanBaselineJSON(marshal(map[string]any{"hostname": "legacy", "mode": "local"})); baselineFailureReason(err) != "legacy_or_unsupported_schema" {
			t.Fatalf("legacy brief reason = %v", err)
		}
		badSchema := cloneTop()
		badSchema["schema_version"] = 2
		if _, err := parseScanBaselineJSON(marshal(badSchema)); baselineFailureReason(err) != "legacy_or_unsupported_schema" {
			t.Fatalf("schema 2 reason = %v", err)
		}
		for _, key := range []string{"schema_version", "created_at", "host", "inventory", "collector_coverage", "advisory_history", "findings"} {
			m := cloneTop()
			delete(m, key)
			_, err := parseScanBaselineJSON(marshal(m))
			if err == nil {
				t.Errorf("missing top key %s accepted", key)
			}
		}
		for _, key := range []string{"packages", "container_packages", "ports", "containers", "services", "tls_targets"} {
			m := cloneTop()
			inv := m["inventory"].(map[string]any)
			inv[key] = nil
			if _, err := parseScanBaselineJSON(marshal(m)); err == nil {
				t.Errorf("null inventory array %s accepted", key)
			}
			inv[key] = []any{nil}
			if _, err := parseScanBaselineJSON(marshal(m)); err == nil {
				t.Errorf("null inventory element %s accepted", key)
			}
		}
		m := cloneTop()
		m["findings"] = []any{nil}
		if _, err := parseScanBaselineJSON(marshal(m)); err == nil {
			t.Fatal("null finding element accepted")
		}
		m = cloneTop()
		ah := m["advisory_history"].(map[string]any)
		ah["sources"] = []any{nil}
		if _, err := parseScanBaselineJSON(marshal(m)); err == nil {
			t.Fatal("null source element accepted")
		}
		m = cloneTop()
		ah = m["advisory_history"].(map[string]any)
		ah["known_advisories"] = []any{nil}
		if _, err := parseScanBaselineJSON(marshal(m)); err == nil {
			t.Fatal("null known advisory element accepted")
		}
		for _, key := range []string{"status", "host_packages_evaluated", "container_packages_evaluated", "sources", "known_advisories", "policy_fingerprint"} {
			m = cloneTop()
			delete(m["advisory_history"].(map[string]any), key)
			if _, err := parseScanBaselineJSON(marshal(m)); err == nil {
				t.Errorf("missing advisory field %s accepted", key)
			}
		}
		if _, err := parseScanBaselineJSON([]byte("{not json")); baselineFailureReason(err) != "malformed_baseline" {
			t.Fatalf("invalid json reason = %v", err)
		}
	})
}

func TestScanBaselineComparisonFailClosed(t *testing.T) {
	now := scanTestBaselineTime()
	facts := scanTestBaselineFacts(now, "compare-host")
	base := scanTestBuildBaseline(t, now, facts, nil, []string{"osv"}, true, nil, scanTestAdvisoryEval(true, []string{"osv"}))
	curr := scanTestBuildBaseline(t, now.Add(time.Minute), facts, nil, []string{"osv"}, true, nil, scanTestAdvisoryEval(true, []string{"osv"}))
	if comp := compareScanBaseline(base, curr, nil); comp.History != models.BaselineHistoryKnown {
		t.Fatalf("baseline compare = %+v, want known", comp)
	}

	runeCases := []struct {
		name   string
		mutate func(*models.ScanBaseline, *models.ScanBaseline)
		reason string
	}{
		{"identity unverified", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			c.Host.IdentitySource = "none"
			c.Host.MachineIDHash = ""
		}, "host_identity_unverified"},
		{"identity source tampered", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.Host.IdentitySource = "ssh_endpoint" }, "host_identity_unverified"},
		{"host mismatch", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			c.Host.Hostname = "other-host"
			c.Host.HostFingerprint = computeHostFingerprint(c.Host)
		}, "host_mismatch"},
		{"fingerprint tampered", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.Host.HostFingerprint = "deadbeef" }, "host_mismatch"},
		{"policy mismatch", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.AdvisoryHistory.PolicyFingerprint = "other" }, "policy_mismatch"},
		{"policy empty", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.AdvisoryHistory.PolicyFingerprint = "" }, "policy_mismatch"},
		{"baseline newer", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.CreatedAt = now.Add(-time.Second) }, "baseline_newer_than_current"},
		{"zero created", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.CreatedAt = time.Time{} }, "malformed_baseline"},
		{"missing core collector", func(_ *models.ScanBaseline, c *models.ScanBaseline) { delete(c.CollectorCoverage, "ssh") }, "collector_coverage_regressed"},
		{"collector regression", func(b *models.ScanBaseline, c *models.ScanBaseline) {
			collected := b.CreatedAt.Add(-time.Minute)
			complete := true
			b.CollectorCoverage["docker"] = models.ScanBaselineCollector{
				Status: models.CollectorStatusComplete, Authoritative: true, CoverageVersion: models.CurrentCoverageVersion,
				StartedAt: &collected, CollectedAt: &collected, PortsCompleteFamilies: &complete,
			}
			r := c.CollectorCoverage["docker"]
			r.Status = models.CollectorStatusPartial
			c.CollectorCoverage["docker"] = r
		}, "collector_coverage_regressed"},
		{"truncated collector", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			r := c.CollectorCoverage["ssh"]
			r.Truncated = true
			c.CollectorCoverage["ssh"] = r
		}, "truncated_collector_coverage"},
		{"partial optional current", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			c.CollectorCoverage["docker"] = models.ScanBaselineCollector{Status: models.CollectorStatusPartial}
		}, "incomplete_collector_coverage"},
		{"ports families false", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			r := b.CollectorCoverage["ports"]
			r.PortsCompleteFamilies = scanTestBoolPtr(false)
			b.CollectorCoverage["ports"] = r
		}, "incomplete_collector_coverage"},
		{"stale collector", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			r := b.CollectorCoverage["packages"]
			old := b.CreatedAt.Add(-models.DefaultMaxFreshnessAge - time.Second)
			r.CollectedAt = &old
			r.StartedAt = nil
			b.CollectorCoverage["packages"] = r
		}, "incomplete_collector_coverage"},
		{"future collector", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			r := b.CollectorCoverage["packages"]
			future := b.CreatedAt.Add(models.DefaultMaxClockSkew + time.Second)
			r.CollectedAt = &future
			b.CollectorCoverage["packages"] = r
		}, "incomplete_collector_coverage"},
		{"coverage version", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			r := b.CollectorCoverage["packages"]
			r.CoverageVersion = models.CurrentCoverageVersion + 1
			b.CollectorCoverage["packages"] = r
		}, "incomplete_collector_coverage"},
		{"non authoritative complete", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			r := b.CollectorCoverage["packages"]
			r.Authoritative = false
			b.CollectorCoverage["packages"] = r
		}, "incomplete_collector_coverage"},
		{"finding collector mismatch", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			b.Findings = []models.ScanBaselineFinding{{Fingerprint: "f", RuleID: analyzer.RuleExposureSensitive, Category: models.CategoryExposure,
				Severity: models.SeverityHigh, Title: "x", Port: 80, Protocol: "tcp", RequiredCollectors: []string{"ports", "firewall"}}}
		}, "malformed_baseline"},
		{"advisory baseline incomplete", func(b *models.ScanBaseline, _ *models.ScanBaseline) {
			b.AdvisoryHistory.Status = models.BaselineAdvisoryIncomplete
			b.AdvisoryHistory.Reason = "advisory_pagination_incomplete"
		}, "advisory_pagination_incomplete"},
		{"advisory host not evaluated", func(_ *models.ScanBaseline, c *models.ScanBaseline) { c.AdvisoryHistory.HostPackagesEvaluated = false }, "incomplete_advisory_history"},
		{"advisory source failed", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			c.AdvisoryHistory.Sources[0].Status = models.BaselineAdvisoryFailed
			c.AdvisoryHistory.Sources[0].Reason = "bundle_expired"
		}, "bundle_expired"},
		{"advisory source names mismatch", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			c.AdvisoryHistory.Sources = []models.ScanBaselineAdvisorySource{}
		}, "incomparable_advisory_sources"},
		{"advisory unknown source", func(_ *models.ScanBaseline, c *models.ScanBaseline) {
			c.AdvisoryHistory.Sources = []models.ScanBaselineAdvisorySource{{Source: "other", Status: models.BaselineAdvisoryComplete}}
		}, "malformed_baseline"},
	}
	for _, tc := range runeCases {
		t.Run(tc.name, func(t *testing.T) {
			b, c := base, curr
			b.CollectorCoverage = cloneCollectorCoverage(base.CollectorCoverage)
			c.CollectorCoverage = cloneCollectorCoverage(curr.CollectorCoverage)
			b.Findings = append([]models.ScanBaselineFinding{}, base.Findings...)
			c.Findings = append([]models.ScanBaselineFinding{}, curr.Findings...)
			b.AdvisoryHistory.Sources = append([]models.ScanBaselineAdvisorySource{}, base.AdvisoryHistory.Sources...)
			c.AdvisoryHistory.Sources = append([]models.ScanBaselineAdvisorySource{}, curr.AdvisoryHistory.Sources...)
			tc.mutate(&b, &c)
			comp := compareScanBaseline(b, c, nil)
			if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != tc.reason {
				t.Fatalf("compare = history=%s reason=%s, want unknown/%s", comp.History, comp.HistoryReason, tc.reason)
			}
		})
	}

	t.Run("improved collector and finding coverage", func(t *testing.T) {
		baseFacts := scanTestBaselineFacts(now, "improve-host")
		baseFacts.CollectorReports["docker"] = models.CollectorReport{Status: models.CollectorStatusSkipped}
		baseFacts.Docker.Containers = []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx", State: "running", Privileged: false}}
		currFacts := scanTestBaselineFacts(now.Add(time.Minute), "improve-host", "docker")
		currFacts.Docker.Containers = []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx", State: "running", Privileged: true}}
		dockerFinding := scanTestBaselineFinding("fp-docker-improve", analyzer.RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, 0,
			map[string]any{"container_id": "c1", "container": "web", "image": "nginx"})
		b := scanTestBuildBaseline(t, now, baseFacts, nil, []string{"osv"}, true, nil, scanTestAdvisoryEval(true, []string{"osv"}))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), currFacts, []models.Finding{dockerFinding}, []string{"osv"}, true, nil, scanTestAdvisoryEval(true, []string{"osv"}))
		comp := compareScanBaseline(b, c, nil)
		if comp.History != models.BaselineHistoryKnown || !reflect.DeepEqual(comp.ImprovedCollectors, []string{"docker"}) || comp.Counts.CollectorCoverageImprovements != 1 {
			t.Fatalf("improvement compare = %+v", comp)
		}
		if len(comp.NewFindings) != 1 || comp.NewFindings[0].Category != models.BaselineCategoryCoverageImprovement {
			t.Fatalf("improved finding delta = %+v", comp.NewFindings)
		}
	})

	t.Run("baseline absent and legacy parse through runScan", func(t *testing.T) {
		now := scanTestBaselineTime()
		scanFacts := scanTestBaselineFacts(now, "absent-host")
		missing := filepath.Join(t.TempDir(), "missing.json")
		brief, err := scanTestRunLocalScan(t, now, scanFacts, scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, BaselinePath: missing}, nil, scanTestMachineID)
		if err != nil {
			t.Fatalf("baseline absent scan: %v", err)
		}
		if brief.Baseline == nil || brief.Baseline.HistoryReason != "baseline_absent" {
			t.Fatalf("baseline absent = %+v", brief.Baseline)
		}
		legacy := filepath.Join(t.TempDir(), "legacy.json")
		if err := os.WriteFile(legacy, []byte(`{"hostname":"absent-host","mode":"local","collected_at":"2026-06-01T11:00:00Z"}`), 0o600); err != nil {
			t.Fatalf("write legacy: %v", err)
		}
		scanFacts = scanTestBaselineFacts(now, "absent-host")
		brief, err = scanTestRunLocalScan(t, now, scanFacts, scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, BaselinePath: legacy}, nil, scanTestMachineID)
		if err != nil {
			t.Fatalf("legacy baseline scan: %v", err)
		}
		if brief.Baseline == nil || brief.Baseline.HistoryReason != "legacy_or_unsupported_schema" {
			t.Fatalf("legacy baseline = %+v", brief.Baseline)
		}
	})
}

func cloneCollectorCoverage(in map[string]models.ScanBaselineCollector) map[string]models.ScanBaselineCollector {
	out := make(map[string]models.ScanBaselineCollector, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func TestScanBaselineRunScanWriteOverwriteAndSecretFree(t *testing.T) {
	now := scanTestBaselineTime()
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	writeOpts := func() scanOptions {
		return scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, WriteBaselinePath: path}
	}
	seedFacts := scanTestBaselineFacts(now, "write-host")
	if _, err := scanTestRunLocalScan(t, now, seedFacts, writeOpts(), nil, scanTestMachineID); err != nil {
		t.Fatalf("seed baseline scan: %v", err)
	}
	seedRaw, present, err := readScanBaselineFile(path)
	if err != nil || !present {
		t.Fatalf("read seeded baseline: %v present=%v", err, present)
	}
	seeded, err := parseScanBaselineJSON(seedRaw)
	if err != nil {
		t.Fatalf("parse seeded baseline: %v", err)
	}
	if seeded.Host.IdentitySource != "machine_id" || !seeded.CreatedAt.Equal(now) {
		t.Fatalf("seeded binding = %+v created=%v", seeded.Host, seeded.CreatedAt)
	}
	if err := validateScanBaselineStructure(seeded); err != nil {
		t.Fatalf("seeded baseline structure: %v", err)
	}

	t.Run("anti-rollback protects newer baseline", func(t *testing.T) {
		older := now.Add(-time.Minute)
		facts := scanTestBaselineFacts(older, "write-host")
		if _, err := scanTestRunLocalScan(t, older, facts, writeOpts(), nil, scanTestMachineID); err == nil || !strings.Contains(err.Error(), "newer") {
			t.Fatalf("older overwrite error = %v, want newer baseline refusal", err)
		}
		raw, _, err := readScanBaselineFile(path)
		if err != nil || !bytes.Equal(raw, seedRaw) {
			t.Fatalf("older scan modified authoritative baseline: err=%v", err)
		}
	})

	t.Run("incomplete coverage cannot overwrite authoritative baseline", func(t *testing.T) {
		later := now.Add(time.Minute)
		facts := scanTestBaselineFacts(later, "write-host")
		rep := facts.CollectorReports["packages"]
		rep.Status = models.CollectorStatusPartial
		rep.Authoritative = false
		facts.CollectorReports["packages"] = rep
		if _, err := scanTestRunLocalScan(t, later, facts, writeOpts(), nil, scanTestMachineID); err == nil || !strings.Contains(err.Error(), "incomplete collector coverage") {
			t.Fatalf("incomplete overwrite error = %v, want collector refusal", err)
		}
		raw, _, err := readScanBaselineFile(path)
		if err != nil || !bytes.Equal(raw, seedRaw) {
			t.Fatalf("incomplete scan modified authoritative baseline: err=%v", err)
		}
	})

	t.Run("identity mismatch cannot overwrite", func(t *testing.T) {
		later := now.Add(2 * time.Minute)
		facts := scanTestBaselineFacts(later, "write-host")
		otherMachine := "fedcba9876543210fedcba9876543210"
		if _, err := scanTestRunLocalScan(t, later, facts, writeOpts(), nil, otherMachine); err == nil || !strings.Contains(err.Error(), "host identity mismatch") {
			t.Fatalf("identity mismatch overwrite error = %v", err)
		}
		raw, _, err := readScanBaselineFile(path)
		if err != nil || !bytes.Equal(raw, seedRaw) {
			t.Fatalf("mismatched identity modified authoritative baseline: err=%v", err)
		}
	})

	t.Run("malformed existing file can be replaced", func(t *testing.T) {
		badPath := filepath.Join(dir, "bad.json")
		if err := os.WriteFile(badPath, []byte("{not valid json"), 0o600); err != nil {
			t.Fatalf("write bad baseline: %v", err)
		}
		later := now.Add(3 * time.Minute)
		facts := scanTestBaselineFacts(later, "write-host")
		opts := writeOpts()
		opts.WriteBaselinePath = badPath
		if _, err := scanTestRunLocalScan(t, later, facts, opts, nil, scanTestMachineID); err != nil {
			t.Fatalf("replace malformed baseline: %v", err)
		}
		raw, present, err := readScanBaselineFile(badPath)
		if err != nil || !present {
			t.Fatalf("read replaced baseline: %v present=%v", err, present)
		}
		parsed, err := parseScanBaselineJSON(raw)
		if err != nil || !parsed.CreatedAt.Equal(later) {
			t.Fatalf("replaced baseline = %v err=%v", parsed.CreatedAt, err)
		}
	})

	t.Run("baseline and write baseline same file compares before write", func(t *testing.T) {
		samePath := filepath.Join(dir, "same.json")
		dockerFacts := func(at time.Time) models.SnapshotFacts {
			f := scanTestBaselineFacts(at, "same-host", "docker")
			f.Docker.Containers = []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx:latest", State: "running", Privileged: true}}
			return f
		}
		first := scanTestBaselineTime()
		if _, err := scanTestRunLocalScan(t, first, dockerFacts(first), scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, WriteBaselinePath: samePath}, nil, scanTestMachineID); err != nil {
			t.Fatalf("seed same-file baseline: %v", err)
		}
		second := first.Add(time.Minute)
		opts := scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, BaselinePath: samePath, WriteBaselinePath: samePath}
		brief, err := scanTestRunLocalScan(t, second, dockerFacts(second), opts, nil, scanTestMachineID)
		if err != nil {
			t.Fatalf("same-file compare and write: %v", err)
		}
		if brief.Baseline == nil || brief.Baseline.History != models.BaselineHistoryKnown || brief.Baseline.Counts.Unchanged != 1 || brief.Baseline.BaselineCreatedAt == nil || !brief.Baseline.BaselineCreatedAt.Equal(first) {
			t.Fatalf("same-file comparison = %+v", brief.Baseline)
		}
		raw, present, err := readScanBaselineFile(samePath)
		if err != nil || !present {
			t.Fatalf("read updated baseline: %v present=%v", err, present)
		}
		updated, err := parseScanBaselineJSON(raw)
		if err != nil || !updated.CreatedAt.Equal(second) {
			t.Fatalf("updated baseline created=%v err=%v", updated.CreatedAt, err)
		}
	})

	t.Run("full inventory compared and written before top limit", func(t *testing.T) {
		topPath := filepath.Join(dir, "top.json")
		at := now.Add(4 * time.Minute)
		facts := scanTestBaselineFacts(at, "top-host", "docker")
		facts.Docker.Containers = []models.DockerContainer{{ID: "c9", Name: "risky", Image: "nginx", State: "running", Privileged: true, DockerSock: true, RunningAsRoot: true}}
		brief, err := scanTestRunLocalScan(t, at, facts, scanOptions{Offline: true, Top: 1, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, WriteBaselinePath: topPath}, nil, scanTestMachineID)
		if err != nil {
			t.Fatalf("top-limit scan: %v", err)
		}
		if len(brief.TopRisks) != 1 {
			t.Fatalf("top risks = %d, want 1", len(brief.TopRisks))
		}
		raw, _, err := readScanBaselineFile(topPath)
		if err != nil {
			t.Fatalf("read top baseline: %v", err)
		}
		parsed, err := parseScanBaselineJSON(raw)
		if err != nil {
			t.Fatalf("parse top baseline: %v", err)
		}
		if len(parsed.Findings) != 3 {
			t.Fatalf("baseline findings = %d, want full inventory of 3 before top limit", len(parsed.Findings))
		}
	})

	t.Run("secret free baseline artifact", func(t *testing.T) {
		secretPath := filepath.Join(dir, "secret.json")
		at := now.Add(5 * time.Minute)
		facts := scanTestBaselineFacts(at, "secret-host.example", "docker")
		rep := facts.CollectorReports["docker"]
		rep.Error = "COLLECTOR_ERROR_SECRET"
		facts.CollectorReports["docker"] = rep
		facts.Processes = []models.ProcessInfo{{PID: 10, User: "0", Comm: "app", Args: "app --token=SUPERSECRET_PROC_ARG"}}
		facts.Services = []models.ServiceInfo{{Unit: "app.service", ActiveState: "active", Process: "app"}}
		opts := scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, SSHIdentity: "/secret/key/path", WriteBaselinePath: secretPath}
		if _, err := scanTestRunLocalScan(t, at, facts, opts, nil, scanTestMachineID); err != nil {
			t.Fatalf("secret-free scan: %v", err)
		}
		raw, _, err := readScanBaselineFile(secretPath)
		if err != nil {
			t.Fatalf("read secret baseline: %v", err)
		}
		text := string(raw)
		for _, forbidden := range []string{"SUPERSECRET_PROC_ARG", "COLLECTOR_ERROR_SECRET", "/secret/key/path", "user@"} {
			if strings.Contains(text, forbidden) {
				t.Fatalf("baseline artifact leaked %q", forbidden)
			}
		}
		if strings.Contains(text, "@") {
			t.Fatalf("baseline artifact contains @: %s", text)
		}
		parsed, err := parseScanBaselineJSON(raw)
		if err != nil || parsed.Host.Endpoint != "" || strings.Contains(parsed.Host.Hostname, "@") {
			t.Fatalf("secret baseline binding = %+v err=%v", parsed.Host, err)
		}
	})
}

func TestScanBaselineCategorizationAndEdgeCases(t *testing.T) {
	now := scanTestBaselineTime()
	hostPkg := models.PackageInfo{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	vulnBase := analyzer.Vulnerability{ID: "GHSA-base-0001", Summary: "base advisory", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-0001"}}
	vulnNew := analyzer.Vulnerability{ID: "CVE-2026-0002", Summary: "new advisory", Severity: models.SeverityCritical, Aliases: []string{"CVE-2026-0002"}}

	t.Run("package upgrade same fingerprint is new inventory", func(t *testing.T) {
		baseFacts := scanTestBaselineFacts(now, "upgrade-host")
		baseFacts.Packages = []models.PackageInfo{hostPkg}
		currPkg := hostPkg
		currPkg.Version = "2.0"
		currFacts := scanTestBaselineFacts(now.Add(time.Minute), "upgrade-host")
		currFacts.Packages = []models.PackageInfo{currPkg}
		baseFinding := scanTestBaselineFinding("fp-cve-upgrade", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
			map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04", "exposed": false}, "CVE-2026-0001")
		currFinding := baseFinding
		currFinding.Evidence = map[string]any{"package": "openssl", "version": "2.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04", "exposed": false}
		b := scanTestBuildBaseline(t, now, baseFacts, []models.Finding{baseFinding}, []string{"osv"}, true, nil,
			scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vulnBase)))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), currFacts, []models.Finding{currFinding}, []string{"osv"}, true, nil,
			scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(currPkg, vulnBase)))
		comp := compareScanBaseline(b, c, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyObservedInventory != 1 || comp.Counts.Unchanged != 0 {
			t.Fatalf("package upgrade compare = %+v", comp)
		}
	})

	t.Run("alias aware newly published advisories", func(t *testing.T) {
		baseFacts := scanTestBaselineFacts(now, "advisory-host")
		baseFacts.Packages = []models.PackageInfo{hostPkg}
		currFacts := scanTestBaselineFacts(now.Add(time.Minute), "advisory-host")
		currFacts.Packages = []models.PackageInfo{hostPkg}
		baseFinding := scanTestBaselineFinding("fp-cve-adv", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
			map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04"}, "CVE-2026-0001")
		currFinding := baseFinding
		currFinding.CVEIDs = []string{"CVE-2026-0001", "CVE-2026-0002"}
		b := scanTestBuildBaseline(t, now, baseFacts, []models.Finding{baseFinding}, []string{"osv"}, true, nil,
			scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vulnBase)))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), currFacts, []models.Finding{currFinding}, []string{"osv"}, true, nil,
			scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vulnBase, vulnNew)))
		comp := compareScanBaseline(b, c, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyPublishedAdvisories != 1 {
			t.Fatalf("new advisory compare = %+v", comp)
		}
		if len(comp.NewFindings) != 1 || comp.NewFindings[0].Category != models.BaselineCategoryNewAdvisory ||
			!reflect.DeepEqual(comp.NewFindings[0].CVEIDs, []string{"CVE-2026-0002"}) {
			t.Fatalf("new advisory delta = %+v", comp.NewFindings)
		}
		comp = compareScanBaseline(b, b, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.Unchanged != 1 {
			t.Fatalf("alias baseline comparison = %+v", comp)
		}
	})

	t.Run("exposure regression and firewalled improvement", func(t *testing.T) {
		makeFacts := func(at time.Time) models.SnapshotFacts {
			f := scanTestBaselineFacts(at, "exposure-host")
			f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 6379, BindAddress: "0.0.0.0", Process: "redis", Public: true}}
			return f
		}
		firewalled := scanTestBaselineFinding("fp-fw-6379", analyzer.RuleExposureFirewalled, models.CategoryExposure, models.SeverityLow, 6379,
			map[string]any{"protocol": "tcp", "port": 6379})
		sensitive := scanTestBaselineFinding("fp-sens-6379", analyzer.RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, 6379,
			map[string]any{"protocol": "tcp", "port": 6379})
		b := scanTestBuildBaseline(t, now, makeFacts(now), []models.Finding{firewalled}, nil, false, nil, baselineAdvisoryEvaluation{})
		c := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute)), []models.Finding{sensitive}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp := compareScanBaseline(b, c, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.GenuineRegressions != 1 {
			t.Fatalf("exposure regression compare = %+v", comp)
		}
		b2 := scanTestBuildBaseline(t, now, makeFacts(now), []models.Finding{sensitive}, nil, false, nil, baselineAdvisoryEvaluation{})
		c2 := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute)), []models.Finding{firewalled}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp = compareScanBaseline(b2, c2, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.Unchanged != 1 || comp.Counts.GenuineRegressions != 0 {
			t.Fatalf("firewalled improvement compare = %+v", comp)
		}
		b3 := scanTestBuildBaseline(t, now, makeFacts(now), nil, nil, false, nil, baselineAdvisoryEvaluation{})
		c3 := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute)), []models.Finding{sensitive}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp = compareScanBaseline(b3, c3, nil)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "unprovable_regression_cause" {
			t.Fatalf("unprovable exposure regression = %+v", comp)
		}
	})

	t.Run("tls portless target classification", func(t *testing.T) {
		makeFacts := func(at time.Time, target string) models.SnapshotFacts {
			f := scanTestBaselineFacts(at, "tls-host", "tls")
			f.TLSCerts = []models.TLSCertInfo{{Source: "probe", Target: target, DaysRemaining: 30}}
			return f
		}
		tlsFinding := func(fp, target string) models.Finding {
			return scanTestBaselineFinding(fp, analyzer.RuleTLSSelfSigned, models.CategoryTLS, models.SeverityLow, 0, map[string]any{"target": target})
		}
		b := scanTestBuildBaseline(t, now, makeFacts(now, "example.com:443"), nil, nil, false, nil, baselineAdvisoryEvaluation{})
		c := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute), "example.com:443"), []models.Finding{tlsFinding("fp-tls-existing", "example.com:443")}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp := compareScanBaseline(b, c, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.GenuineRegressions != 1 {
			t.Fatalf("existing tls target compare = %+v", comp)
		}
		cNew := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute), "new.example:443"), []models.Finding{tlsFinding("fp-tls-new", "new.example:443")}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp = compareScanBaseline(b, cNew, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyObservedInventory != 1 {
			t.Fatalf("new tls target compare = %+v", comp)
		}
	})

	t.Run("container replacement protocol swap and port shift", func(t *testing.T) {
		makeFacts := func(at time.Time, id, image string, ports []models.ListeningSocket, containers []models.DockerContainer) models.SnapshotFacts {
			f := scanTestBaselineFacts(at, "docker-host", "docker")
			f.Ports = ports
			f.Docker.Containers = containers
			return f
		}
		baseContainer := models.DockerContainer{ID: "oldid", Name: "web", Image: "nginx", State: "running", Privileged: true}
		currContainer := models.DockerContainer{ID: "newid", Name: "web", Image: "nginx", State: "running", Privileged: true}
		basePort := models.ListeningSocket{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "oldid", ContainerName: "web"}
		currPort := models.ListeningSocket{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "newid", ContainerName: "web"}
		dockerFinding := func(fp, id, name string) models.Finding {
			return scanTestBaselineFinding(fp, analyzer.RuleDockerPrivileged, models.CategoryDocker, models.SeverityHigh, 0,
				map[string]any{"container_id": id, "container": name, "image": "nginx"})
		}
		b := scanTestBuildBaseline(t, now, makeFacts(now, "oldid", "nginx", []models.ListeningSocket{basePort}, []models.DockerContainer{baseContainer}),
			[]models.Finding{dockerFinding("fp-docker-same", "oldid", "web")}, nil, false, nil, baselineAdvisoryEvaluation{})
		c := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute), "newid", "nginx", []models.ListeningSocket{currPort}, []models.DockerContainer{currContainer}),
			[]models.Finding{dockerFinding("fp-docker-same", "newid", "web")}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp := compareScanBaseline(b, c, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyObservedInventory != 1 {
			t.Fatalf("container replacement compare = %+v", comp)
		}

		sameContainer := models.DockerContainer{ID: "c1", Name: "web", Image: "nginx", State: "running", Privileged: true}
		tcpPort := models.ListeningSocket{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "c1", ContainerName: "web"}
		udpPort := models.ListeningSocket{Protocol: "udp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "c1", ContainerName: "web"}
		toxicFinding := func(fp string) models.Finding {
			return scanTestBaselineFinding(fp, analyzer.RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, 8080,
				map[string]any{"port": 8080, "container": "web", "container_id": "c1", "image": "nginx", "privileged": true})
		}
		bt := scanTestBuildBaseline(t, now, makeFacts(now, "c1", "nginx", []models.ListeningSocket{tcpPort}, []models.DockerContainer{sameContainer}),
			[]models.Finding{toxicFinding("fp-toxic-docker")}, nil, false, nil, baselineAdvisoryEvaluation{})
		ct := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute), "c1", "nginx", []models.ListeningSocket{udpPort}, []models.DockerContainer{sameContainer}),
			[]models.Finding{toxicFinding("fp-toxic-docker")}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp = compareScanBaseline(bt, ct, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyObservedInventory != 1 {
			t.Fatalf("docker protocol swap compare = %+v", comp)
		}

		portOld := models.ListeningSocket{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "c1", ContainerName: "web"}
		portNew := models.ListeningSocket{Protocol: "tcp", Port: 9090, BindAddress: "0.0.0.0", Public: true, ContainerID: "c1", ContainerName: "web"}
		oldFinding := scanTestBaselineFinding("fp-toxic-old", analyzer.RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, 8080,
			map[string]any{"port": 8080, "container": "web", "container_id": "c1", "image": "nginx", "privileged": true})
		newFinding := scanTestBaselineFinding("fp-toxic-new", analyzer.RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, 9090,
			map[string]any{"port": 9090, "container": "web", "container_id": "c1", "image": "nginx", "privileged": true})
		bf := scanTestBaselineFacts(now, "docker-host", "docker")
		bf.Ports = []models.ListeningSocket{portOld, portNew}
		bf.Docker.Containers = []models.DockerContainer{sameContainer}
		cf := scanTestBaselineFacts(now.Add(time.Minute), "docker-host", "docker")
		cf.Ports = []models.ListeningSocket{portNew}
		cf.Docker.Containers = []models.DockerContainer{sameContainer}
		bShift := scanTestBuildBaseline(t, now, bf, []models.Finding{oldFinding}, nil, false, nil, baselineAdvisoryEvaluation{})
		cShift := scanTestBuildBaseline(t, now.Add(time.Minute), cf, []models.Finding{newFinding}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp = compareScanBaseline(bShift, cShift, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.Unchanged != 1 || comp.Counts.GenuineRegressions != 0 {
			t.Fatalf("docker port shift compare = %+v", comp)
		}

		baseNS := models.DockerContainer{ID: "c1", Name: "web", Image: "nginx", State: "running"}
		currNS := baseNS
		currNS.HostNetwork = true
		bNS := scanTestBuildBaseline(t, now, makeFacts(now, "c1", "nginx", []models.ListeningSocket{portOld}, []models.DockerContainer{baseNS}), nil, nil, false, nil, baselineAdvisoryEvaluation{})
		cNS := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute), "c1", "nginx", []models.ListeningSocket{portOld}, []models.DockerContainer{currNS}), []models.Finding{oldFinding}, nil, false, nil, baselineAdvisoryEvaluation{})
		comp = compareScanBaseline(bNS, cNS, nil)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "unprovable_regression_cause" {
			t.Fatalf("namespace-only toxic docker = %+v, want unprovable", comp)
		}
	})

	t.Run("toxic service severity only upgrade and deterioration", func(t *testing.T) {
		makeFacts := func(at time.Time) models.SnapshotFacts {
			f := scanTestBaselineFacts(at, "toxic-service-host")
			f.Packages = []models.PackageInfo{hostPkg}
			f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "openssl", Public: true}}
			return f
		}
		cveFinding := func(exposed *bool) models.Finding {
			ev := map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04"}
			if exposed != nil {
				ev["exposed"] = *exposed
			}
			return scanTestBaselineFinding("fp-cve-toxic", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0, ev, "CVE-2026-0001")
		}
		toxicFinding := scanTestBaselineFinding("fp-toxic-service", analyzer.RuleToxicPublicService, models.CategoryToxicCombo, models.SeverityCritical, 443,
			map[string]any{"package": "openssl", "version": "1.0", "port": 443, "protocol": "tcp"}, "CVE-2026-0001")
		baseEval := scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vulnBase))
		currEval := scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vulnBase))
		bTrue := scanTestBuildBaseline(t, now, makeFacts(now), []models.Finding{cveFinding(scanTestBoolPtr(true))}, []string{"osv"}, true, nil, baseEval)
		c := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute)), []models.Finding{toxicFinding}, []string{"osv"}, true, nil, currEval)
		comp := compareScanBaseline(bTrue, c, nil)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "unprovable_regression_cause" {
			t.Fatalf("severity-only toxic service = %+v, want unprovable", comp)
		}
		bFalse := scanTestBuildBaseline(t, now, makeFacts(now), []models.Finding{cveFinding(scanTestBoolPtr(false))}, []string{"osv"}, true, nil, baseEval)
		comp = compareScanBaseline(bFalse, c, nil)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.GenuineRegressions != 1 {
			t.Fatalf("toxic service exposure deterioration = %+v", comp)
		}
	})

	t.Run("container toxic service ecosystem never falls back to host packages", func(t *testing.T) {
		facts := scanTestBaselineFacts(now, "container-eco-host", "container_packages")
		facts.Packages = []models.PackageInfo{hostPkg}
		facts.ContainerPackages = []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "web", Image: "alpine", Name: "openssl", Version: "1.0", Arch: "x86_64", Ecosystem: "Alpine:v3.20", Manager: "apk"},
		}
		finding := scanTestBaselineFinding("fp-toxic-container", analyzer.RuleToxicPublicService, models.CategoryToxicCombo, models.SeverityCritical, 443,
			map[string]any{"package": "openssl", "version": "1.0", "container_id": "c1", "container": "web"}, "CVE-2026-0001")
		converted, issue := convertScanBaselineFindings(facts, []models.Finding{finding})
		if issue != "" || len(converted) != 1 || converted[0].Ecosystem != "Alpine:v3.20" {
			t.Fatalf("container ecosystem reconstruction = %+v issue=%q", converted, issue)
		}
		facts.ContainerPackages = append(facts.ContainerPackages, models.ContainerPackageInfo{
			ContainerID: "c1", ContainerName: "web", Image: "alpine", Name: "openssl", Version: "1.0", Arch: "x86_64", Ecosystem: "Alpine:v3.21", Manager: "apk",
		})
		_, issue = convertScanBaselineFindings(facts, []models.Finding{finding})
		if issue != "ambiguous_inventory_match" {
			t.Fatalf("ambiguous container ecosystem issue = %q", issue)
		}
		facts.ContainerPackages = nil
		_, issue = convertScanBaselineFindings(facts, []models.Finding{finding})
		if issue != "ambiguous_inventory_match" {
			t.Fatalf("missing container ecosystem fell back to host: issue=%q", issue)
		}
		hostAmbiguous := scanTestBaselineFacts(now, "host-eco-host")
		hostAmbiguous.Packages = []models.PackageInfo{hostPkg, {Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Debian:12", Manager: "dpkg"}}
		hostAmbiguous.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "openssl", Public: true}}
		hostFinding := scanTestBaselineFinding("fp-toxic-host", analyzer.RuleToxicPublicService, models.CategoryToxicCombo, models.SeverityCritical, 443,
			map[string]any{"package": "openssl", "version": "1.0", "port": 443, "protocol": "tcp"}, "CVE-2026-0001")
		_, issue = convertScanBaselineFindings(hostAmbiguous, []models.Finding{hostFinding})
		if issue != "ambiguous_inventory_match" {
			t.Fatalf("ambiguous host ecosystem issue = %q", issue)
		}
		ambiguousResult := buildScanBaseline(scanBaselineBuildInput{
			Now: now, Mode: "local", HostID: "scan-host", ObservedHostname: hostAmbiguous.Host.Hostname, MachineIDRaw: scanTestMachineID,
			Facts: hostAmbiguous, Findings: []models.Finding{hostFinding}, Policy: scanTestBaselinePolicy(true, nil),
			Advisory: scanTestAdvisoryEval(true, []string{"osv"}, scanTestOSVOutcome(hostPkg, vulnBase)), SourceNames: []string{"osv"}, LiveOSV: true,
		})
		if ambiguousResult.IssueReason != "ambiguous_inventory_match" {
			t.Fatalf("ambiguous build reason = %q", ambiguousResult.IssueReason)
		}
		cleanFacts := scanTestBaselineFacts(now, "host-eco-host")
		cleanFacts.Packages = []models.PackageInfo{hostPkg}
		cleanFacts.Ports = hostAmbiguous.Ports
		baseClean := scanTestBuildBaseline(t, now, cleanFacts, nil, []string{"osv"}, true, nil, scanTestAdvisoryEval(true, []string{"osv"}))
		comp := compareScanBaselineWithBuildIssue(baseClean, ambiguousResult.Baseline, nil, ambiguousResult.IssueReason)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "ambiguous_inventory_match" {
			t.Fatalf("ambiguous comparison = %+v", comp)
		}
	})
}

func scanTestParseBundle(t *testing.T, generated time.Time, advisories ...models.TriageAdvisory) *analyzer.OfflineBundle {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"generated_at": generated,
		"advisories":   advisories,
		"kev_cves":     map[string]string{},
		"epss_scores":  map[string]any{},
	})
	if err != nil {
		t.Fatalf("marshal test bundle: %v", err)
	}
	bundle, err := analyzer.ParseOfflineBundle(raw)
	if err != nil {
		t.Fatalf("parse test bundle: %v", err)
	}
	return bundle
}

func scanTestBundleAdvisory(id, affectedName, version string, eco string) models.TriageAdvisory {
	return models.TriageAdvisory{
		ID: id, Aliases: []string{id}, Summary: "advisory " + id, Severity: models.SeverityHigh,
		AffectedPackages: []models.AdvisoryAffectedPackage{{Name: affectedName, Ecosystem: eco, Introduced: "0", Fixed: version}},
	}
}

func TestScanBaselineBundleComparabilityAndAmendedRanges(t *testing.T) {
	now := scanTestBaselineTime()
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	unrelated := func(id string) models.TriageAdvisory {
		return scanTestBundleAdvisory(id, "unrelated", "9.9.9", "Ubuntu:24.04")
	}
	cveFinding := func(fp, id string) models.Finding {
		return scanTestBaselineFinding(fp, analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
			map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04"}, id)
	}
	vuln := func(id string) analyzer.Vulnerability {
		return analyzer.Vulnerability{ID: id, Summary: "vuln " + id, Severity: models.SeverityHigh, Aliases: []string{id}}
	}
	bundleFacts := func(at time.Time) models.SnapshotFacts {
		f := scanTestBaselineFacts(at, "bundle-host")
		f.Packages = []models.PackageInfo{pkg}
		return f
	}

	t.Run("monotonic superset bundle allows new advisory", func(t *testing.T) {
		baseBundle := scanTestParseBundle(t, now.Add(-time.Hour), unrelated("CVE-2026-1001"))
		currBundle := scanTestParseBundle(t, now, unrelated("CVE-2026-1001"), unrelated("CVE-2026-1002"))
		b := scanTestBuildBaseline(t, now, bundleFacts(now), nil, []string{"offline_bundle"}, false, baseBundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), bundleFacts(now.Add(time.Minute)), []models.Finding{cveFinding("fp-new-adv", "CVE-2026-1002")},
			[]string{"offline_bundle"}, false, currBundle, scanTestAdvisoryEval(false, []string{"offline_bundle"}, scanTestOSVOutcome(pkg, vuln("CVE-2026-1002"))))
		comp := compareScanBaseline(b, c, currBundle)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyPublishedAdvisories != 1 {
			t.Fatalf("superset bundle compare = %+v", comp)
		}
	})

	t.Run("amended range in offline bundle fails closed", func(t *testing.T) {
		baseBundle := scanTestParseBundle(t, now.Add(-time.Hour), unrelated("CVE-2026-2001"))
		amended := scanTestBundleAdvisory("CVE-2026-2001", "openssl", "0.5", "Ubuntu:24.04")
		currBundle := scanTestParseBundle(t, now, amended, unrelated("CVE-2026-2002"))
		b := scanTestBuildBaseline(t, now, bundleFacts(now), nil, []string{"offline_bundle"}, false, baseBundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), bundleFacts(now.Add(time.Minute)), []models.Finding{cveFinding("fp-amended", "CVE-2026-2001")},
			[]string{"offline_bundle"}, false, currBundle, scanTestAdvisoryEval(false, []string{"offline_bundle"}, scanTestOSVOutcome(pkg, vuln("CVE-2026-2001"))))
		comp := compareScanBaseline(b, c, currBundle)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "advisory_range_amended_in_bundle" {
			t.Fatalf("offline amended bundle = %+v", comp)
		}
	})

	t.Run("amended range in bundle plus osv fails closed", func(t *testing.T) {
		bundle := scanTestParseBundle(t, now, unrelated("CVE-2026-2101"))
		sources := []string{"offline_bundle", "osv"}
		b := scanTestBuildBaseline(t, now, bundleFacts(now), nil, sources, true, bundle,
			scanTestAdvisoryEval(true, sources))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), bundleFacts(now.Add(time.Minute)), []models.Finding{cveFinding("fp-amended-osv", "CVE-2026-2101")},
			sources, true, bundle, scanTestAdvisoryEval(true, sources, scanTestOSVOutcome(pkg, vuln("CVE-2026-2101"))))
		comp := compareScanBaseline(b, c, bundle)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "advisory_range_amended_in_bundle" {
			t.Fatalf("bundle+osv amended bundle = %+v", comp)
		}
	})

	t.Run("offline bundle identical digest new advisory incomparable", func(t *testing.T) {
		bundle := scanTestParseBundle(t, now, unrelated("CVE-2026-2201"))
		b := scanTestBuildBaseline(t, now, bundleFacts(now), nil, []string{"offline_bundle"}, false, bundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), bundleFacts(now.Add(time.Minute)), []models.Finding{cveFinding("fp-same-bundle", "CVE-2026-2202")},
			[]string{"offline_bundle"}, false, bundle, scanTestAdvisoryEval(false, []string{"offline_bundle"}, scanTestOSVOutcome(pkg, vuln("CVE-2026-2202"))))
		comp := compareScanBaseline(b, c, bundle)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
			t.Fatalf("identical offline bundle new advisory = %+v", comp)
		}
	})

	t.Run("differently scoped bundles fail closed", func(t *testing.T) {
		baseBundle := scanTestParseBundle(t, now.Add(-time.Hour), scanTestBundleAdvisory("CVE-2026-2301", "other", "9.9.9", "Ubuntu:24.04"))
		currBundle := scanTestParseBundle(t, now, scanTestBundleAdvisory("CVE-2026-2302", "other", "9.9.9", "Ubuntu:24.04"))
		facts := scanTestBaselineFacts(now, "bundle-scope-host")
		currFacts := scanTestBaselineFacts(now.Add(time.Minute), "bundle-scope-host")
		b := scanTestBuildBaseline(t, now, facts, nil, []string{"offline_bundle"}, false, baseBundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), currFacts, nil, []string{"offline_bundle"}, false, currBundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		comp := compareScanBaseline(b, c, currBundle)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
			t.Fatalf("differing scoped bundles = %+v", comp)
		}
	})

	t.Run("bundle ecosystem coverage and generated at ordering", func(t *testing.T) {
		wrongEco := scanTestParseBundle(t, now, scanTestBundleAdvisory("CVE-2026-2401", "other", "9.9.9", "Debian:12"))
		facts := bundleFacts(now)
		currFacts := bundleFacts(now.Add(time.Minute))
		b := scanTestBuildBaseline(t, now, facts, nil, []string{"offline_bundle"}, false, wrongEco,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		c := scanTestBuildBaseline(t, now.Add(time.Minute), currFacts, nil, []string{"offline_bundle"}, false, wrongEco,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		comp := compareScanBaseline(b, c, wrongEco)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
			t.Fatalf("bundle ecosystem mismatch = %+v", comp)
		}
		baseBundle := scanTestParseBundle(t, now, unrelated("CVE-2026-2501"))
		rolledBack := scanTestParseBundle(t, now.Add(-time.Hour), unrelated("CVE-2026-2501"))
		b = scanTestBuildBaseline(t, now, facts, nil, []string{"offline_bundle"}, false, baseBundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		c = scanTestBuildBaseline(t, now.Add(time.Minute), currFacts, nil, []string{"offline_bundle"}, false, rolledBack,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		comp = compareScanBaseline(b, c, rolledBack)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
			t.Fatalf("bundle generated_at rollback = %+v", comp)
		}
	})

	t.Run("unconstrained affected packages are usable", func(t *testing.T) {
		adv := models.TriageAdvisory{ID: "CVE-2026-4444", Aliases: []string{"GHSA-4444"}, Severity: models.SeverityMedium,
			AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "unconstrained-pkg"}}}
		bundle := scanTestParseBundle(t, now, adv)
		meta := analyzeOfflineBundleMetadata(bundle)
		if meta.Usable != 1 || meta.Advisories != 1 || meta.CoverageDigest == "" || !reflect.DeepEqual(meta.Ecosystems, []string{"*"}) {
			t.Fatalf("unconstrained metadata = %+v", meta)
		}
		if !reflect.DeepEqual(meta.AdvisoryIDs, []string{"CVE-2026-4444", "GHSA-4444"}) {
			t.Fatalf("unconstrained advisory ids = %v", meta.AdvisoryIDs)
		}
	})

	t.Run("oversized identical bundle bundle plus osv guard", func(t *testing.T) {
		advisories := make([]models.TriageAdvisory, 0, models.MaxBaselineBundleSupersetIDs+1)
		for i := 1; i <= models.MaxBaselineBundleSupersetIDs+1; i++ {
			id := fmt.Sprintf("CVE-2026-%05d", i)
			advisories = append(advisories, models.TriageAdvisory{
				ID: id, Aliases: []string{id}, Summary: "advisory", Severity: models.SeverityLow,
				AffectedPackages: []models.AdvisoryAffectedPackage{{Name: "unrelated", Ecosystem: "Ubuntu:24.04"}},
			})
		}
		bundle := scanTestParseBundle(t, now, advisories...)
		meta := analyzeOfflineBundleMetadata(bundle)
		if meta.Usable != models.MaxBaselineBundleSupersetIDs+1 || len(meta.AdvisoryIDs) != 0 || len(meta.ExpandedIDs) != models.MaxBaselineBundleSupersetIDs+1 {
			t.Fatalf("oversized metadata = usable=%d capped=%d expanded=%d", meta.Usable, len(meta.AdvisoryIDs), len(meta.ExpandedIDs))
		}
		sources := []string{"offline_bundle", "osv"}
		b := scanTestBuildBaseline(t, now, bundleFacts(now), nil, sources, true, bundle,
			scanTestAdvisoryEval(true, sources))
		outside := scanTestBaselineFinding("fp-oversized-outside", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
			map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04"}, "CVE-2027-99999")
		cOutside := scanTestBuildBaseline(t, now.Add(time.Minute), bundleFacts(now.Add(time.Minute)), []models.Finding{outside}, sources, true, bundle,
			scanTestAdvisoryEval(true, sources, scanTestOSVOutcome(pkg, vuln("CVE-2027-99999"))))
		comp := compareScanBaseline(b, cOutside, nil)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
			t.Fatalf("oversized identical without in-memory bundle = %+v", comp)
		}
		comp = compareScanBaseline(b, cOutside, bundle)
		if comp.History != models.BaselineHistoryKnown || comp.Counts.NewlyPublishedAdvisories != 1 {
			t.Fatalf("oversized identical with in-memory bundle = %+v", comp)
		}
		inside := scanTestBaselineFinding("fp-oversized-inside", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
			map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04"}, "CVE-2026-00001")
		cInside := scanTestBuildBaseline(t, now.Add(time.Minute), bundleFacts(now.Add(time.Minute)), []models.Finding{inside}, sources, true, bundle,
			scanTestAdvisoryEval(true, sources, scanTestOSVOutcome(pkg, vuln("CVE-2026-00001"))))
		comp = compareScanBaseline(b, cInside, bundle)
		if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "advisory_range_amended_in_bundle" {
			t.Fatalf("oversized identical corporal membership = %+v", comp)
		}
	})
}

func TestBuildTopImpactPlanAndBriefRendering(t *testing.T) {
	if plan := BuildTopImpactPlan(nil, nil); plan != nil {
		t.Fatalf("empty paths plan = %+v, want nil", plan)
	}
	t.Run("budget action specific findings and priority", func(t *testing.T) {
		findings := []models.Finding{
			{ID: "fa", Remediation: "Upgrade openssl"},
			{ID: "fb", Remediation: "Upgrade nginx"},
		}
		paths := make([]models.AttackPath, 0, 10)
		for i := 1; i <= 6; i++ {
			path := models.AttackPath{
				ID: fmt.Sprintf("p%02d", i), Severity: models.SeverityHigh, PriorityScore: i * 10,
				Remediation: []string{"Upgrade openssl"}, FindingIDs: []string{"fa"},
			}
			if i == 3 {
				path.FindingIDs = []string{"fb"}
			}
			paths = append(paths, path)
		}
		for i := 7; i <= 10; i++ {
			paths = append(paths, models.AttackPath{
				ID: fmt.Sprintf("p%02d", i), Severity: models.SeverityCritical, PriorityScore: i * 10,
				Remediation: []string{"Upgrade nginx"}, FindingIDs: []string{"fb"},
			})
		}
		plan := BuildTopImpactPlan(paths, findings)
		if plan == nil || plan.TotalAttackPaths != 10 || plan.SelectedActionCount != 2 || plan.CoveredAttackPaths != 10 || plan.CoveragePercent != 100 || plan.CoveredFindings != 2 {
			t.Fatalf("plan summary = %+v", plan)
		}
		if len(plan.Actions) != 2 || plan.Actions[0].Remediation != "Upgrade openssl" || plan.Actions[0].PathsCovered != 6 ||
			plan.Actions[0].FindingsCovered != 1 || plan.Actions[0].MaxPriority != 60 {
			t.Fatalf("first action = %+v", plan.Actions)
		}
		if plan.Actions[1].Remediation != "Upgrade nginx" || plan.Actions[1].PathsCovered != 4 || plan.Actions[1].FindingsCovered != 1 ||
			plan.Actions[1].MaxPriority != 100 || plan.Actions[1].MaxSeverity != models.SeverityCritical {
			t.Fatalf("second action = %+v", plan.Actions[1])
		}
		if !reflect.DeepEqual(plan.Actions[0].PathIDs, []string{"p01", "p02", "p03", "p04", "p05", "p06"}) {
			t.Fatalf("first action path ids = %v", plan.Actions[0].PathIDs)
		}
	})
	t.Run("greedy tie breakers", func(t *testing.T) {
		paths := []models.AttackPath{
			{ID: "p1", Severity: models.SeverityHigh, PriorityScore: 50, Remediation: []string{"B action"}},
			{ID: "p2", Severity: models.SeverityHigh, PriorityScore: 50, Remediation: []string{"A action"}},
			{ID: "p3", Severity: models.SeverityHigh, PriorityScore: 10, Remediation: []string{"C action"}},
			{ID: "p4", Severity: models.SeverityHigh, PriorityScore: 10, Remediation: []string{"D action"}},
			{ID: "p5", Severity: models.SeverityHigh, PriorityScore: 10, Remediation: []string{"E action"}},
		}
		plan := BuildTopImpactPlan(paths, nil)
		if len(plan.Actions) != 1 || plan.Actions[0].Remediation != "A action" {
			t.Fatalf("tie-break plan = %+v", plan)
		}
	})
	t.Run("nil safe render guard and priority fields", func(t *testing.T) {
		path := models.AttackPath{
			ID: "p1", Severity: models.SeverityHigh, Score: 70, PriorityScore: 77, PriorityVersion: "v1",
			Title: "Exposed service", Summary: "summary", Remediation: []string{"Patch service"},
		}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "plan-host", Mode: "local",
			Explanation: models.HostRiskExplanation{Hostname: "plan-host", AttackPaths: []models.AttackPath{path}},
		})
		if brief.TopImpactPlan == nil || brief.TopImpactPlan.TotalAttackPaths != 1 {
			t.Fatalf("single path plan = %+v", brief.TopImpactPlan)
		}
		if len(brief.TopRisks) != 1 || brief.TopRisks[0].PriorityScore != 77 || brief.TopRisks[0].PriorityVersion != "v1" {
			t.Fatalf("brief priority fields = %+v", brief.TopRisks)
		}
		var singleOut bytes.Buffer
		RenderSecurityBrief(&singleOut, brief, false)
		if strings.Contains(singleOut.String(), "Top Impact Plan") {
			t.Fatalf("single path no-baseline brief rendered top impact plan:\n%s", singleOut.String())
		}
		brief.Baseline = &models.ScanBaselineComparison{History: models.BaselineHistoryUnknown, HistoryReason: "baseline_absent"}
		var withBaseline bytes.Buffer
		RenderSecurityBrief(&withBaseline, brief, false)
		if !strings.Contains(withBaseline.String(), "Top Impact Plan") || !strings.Contains(withBaseline.String(), "Patch service") {
			t.Fatalf("baseline brief did not render top impact plan:\n%s", withBaseline.String())
		}
		twoPaths := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "plan-host", Mode: "local",
			Explanation: models.HostRiskExplanation{Hostname: "plan-host", AttackPaths: []models.AttackPath{path, path}},
		})
		var twoOut bytes.Buffer
		RenderSecurityBrief(&twoOut, twoPaths, false)
		if !strings.Contains(twoOut.String(), "Top Impact Plan") {
			t.Fatalf("two-path brief did not render top impact plan:\n%s", twoOut.String())
		}
		manual := SecurityBrief{TopImpactPlan: &models.TopImpactPlan{TotalAttackPaths: 1, Actions: []models.TopImpactAction{{Remediation: "Do CVE-2026-0001"}}}}
		var manualOut bytes.Buffer
		RenderSecurityBrief(&manualOut, manual, false)
		if strings.Contains(manualOut.String(), "Top Impact Plan") {
			t.Fatalf("manual single-path plan rendered without baseline:\n%s", manualOut.String())
		}
	})

	t.Run("terminal advisory scrubbing extended sixty and multi path", func(t *testing.T) {
		scrubbed := scrubTerminalAdvisoryIDs("Patch CVE-2026-12345 GHSA-abcd-1234-wxyz USN-1234-1 DSA-5678-1 now")
		for _, token := range []string{"CVE-2026-12345", "GHSA-abcd-1234-wxyz", "USN-1234-1", "DSA-5678-1"} {
			if strings.Contains(scrubbed, token) {
				t.Fatalf("scrub left %s in %q", token, scrubbed)
			}
		}
		if !strings.Contains(scrubbed, "Patch") || !strings.Contains(scrubbed, "now") {
			t.Fatalf("scrub damaged text: %q", scrubbed)
		}
		cveIDs := make([]string, 0, 60)
		nodes := []models.GraphNode{
			{ID: "internet", Kind: models.GraphNodeInternet, Label: "Internet"},
			{ID: "host", Kind: models.GraphNodeHost, Label: "multi-host"},
			{ID: "pkg", Kind: models.GraphNodePackage, Label: "openssl"},
		}
		for i := 1; i <= 60; i++ {
			label := fmt.Sprintf("CVE-2026-%04d", i)
			cveIDs = append(cveIDs, label)
			node := models.GraphNode{ID: "cve:" + label, Kind: models.GraphNodeCVE, Label: label, Severity: models.SeverityMedium, Metadata: map[string]any{"epss_score": 0.01}}
			switch label {
			case "CVE-2026-0007":
				node.Severity = models.SeverityCritical
				node.Metadata = map[string]any{"epss_score": 0.99}
			case "CVE-2026-0042":
				node.Severity = models.SeverityHigh
				node.Metadata = map[string]any{"kev": true, "epss_score": 0.90}
			case "CVE-2026-0050":
				node.Severity = models.SeverityHigh
				node.Metadata = map[string]any{"kev": true, "epss_score": 0.10}
			}
			nodes = append(nodes, node)
		}
		remediation := "Patch packages for " + strings.Join(cveIDs, " ") + " GHSA-abcd-1234-wxyz USN-1234-1 DSA-5678-1"
		paths := make([]models.AttackPath, 0, 3)
		for i := 1; i <= 3; i++ {
			paths = append(paths, models.AttackPath{
				ID: fmt.Sprintf("ap%d", i), Severity: models.SeverityCritical, Score: 90, PriorityScore: 80,
				Title: "Internet-exposed package vulnerabilities", Summary: "multi-host is exposed",
				Nodes: nodes, Remediation: []string{remediation},
			})
		}
		brief := BuildSecurityBrief(SecurityBriefInput{
			Hostname: "multi-host", Mode: "local", TopN: 0,
			Explanation: models.HostRiskExplanation{Hostname: "multi-host", AttackPaths: paths},
		})
		if brief.TopImpactPlan == nil || len(brief.TopImpactPlan.Actions) == 0 {
			t.Fatal("missing top impact plan for multi path brief")
		}
		encoded, err := json.Marshal(brief)
		if err != nil {
			t.Fatalf("marshal multi path brief: %v", err)
		}
		for _, id := range []string{"CVE-2026-0007", "CVE-2026-0001", "GHSA-abcd-1234-wxyz", "USN-1234-1", "DSA-5678-1"} {
			if !bytes.Contains(encoded, []byte(id)) {
				t.Fatalf("json brief lost advisory id %s", id)
			}
		}
		var out bytes.Buffer
		RenderSecurityBrief(&out, brief, false)
		rendered := out.String()
		if !strings.Contains(rendered, "Top Impact Plan") {
			t.Fatalf("multi path brief missing top impact plan:\n%s", rendered)
		}
		for _, token := range []string{"GHSA-abcd-1234-wxyz", "USN-1234-1", "DSA-5678-1"} {
			if strings.Contains(rendered, token) {
				t.Fatalf("rendered brief leaked scrubbed advisory %s:\n%s", token, rendered)
			}
		}
		topThree := []string{"CVE-2026-0007", "CVE-2026-0042", "CVE-2026-0050"}
		for _, id := range cveIDs {
			isTop := slices.Contains(topThree, id)
			count := strings.Count(rendered, id)
			if isTop && count != len(paths) {
				t.Fatalf("top CVE %s appears %d times, want %d:\n%s", id, count, len(paths), rendered)
			}
			if !isTop && count != 0 {
				t.Fatalf("unranked CVE %s leaked into rendered output %d times:\n%s", id, count, rendered)
			}
		}
	})
}

func TestScanBaselineRecorderLosslessFallback(t *testing.T) {
	now := scanTestBaselineTime()
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	bundle := scanTestParseBundle(t, now, scanTestBundleAdvisory("CVE-2026-5001", "openssl", "9.9.9", "Ubuntu:24.04"))
	stub := &scanTestPlainOSV{out: map[string][]analyzer.Vulnerability{
		"openssl@1.0": {{ID: "CVE-2026-5002", Summary: "osv vuln", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-5002"}}},
	}}
	rec := newBaselineOSVRecorder(stub, bundle, true)
	out, err := rec.QueryBatch(context.Background(), []models.PackageInfo{pkg})
	if err != nil {
		t.Fatalf("recorder fallback query: %v", err)
	}
	ids := map[string]bool{}
	for _, v := range out["openssl@1.0"] {
		ids[v.ID] = true
	}
	if !ids["CVE-2026-5001"] || !ids["CVE-2026-5002"] {
		t.Fatalf("fallback combined out = %+v, want bundle and osv ids", out)
	}
	ev := rec.evaluation()
	if !ev.Called || !ev.Report.BundleEvaluated || !ev.Report.OSVEvaluated || ev.Report.BundleErr != nil {
		t.Fatalf("fallback evaluation report = %+v", ev.Report)
	}
	if len(ev.Report.PerPackage) != 1 || len(ev.Report.PerPackage[0].Vulns) != 2 {
		t.Fatalf("fallback per package = %+v", ev.Report.PerPackage)
	}

	t.Run("custom reporter flags propagate through runScan", func(t *testing.T) {
		facts := scanTestBaselineFacts(now, "recorder-host")
		facts.Packages = []models.PackageInfo{pkg}
		reporter := &scanTestReporterOSV{report: analyzer.OSVBatchReport{OSVEvaluated: true, UnconsumedPagination: true}}
		path := filepath.Join(t.TempDir(), "recorder-baseline.json")
		opts := scanOptions{Offline: false, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, WriteBaselinePath: path}
		if _, err := scanTestRunLocalScan(t, now, facts, opts, reporter, scanTestMachineID); err != nil {
			t.Fatalf("runScan reporter flag: %v", err)
		}
		raw, _, err := readScanBaselineFile(path)
		if err != nil {
			t.Fatalf("read recorder baseline: %v", err)
		}
		parsed, err := parseScanBaselineJSON(raw)
		if err != nil {
			t.Fatalf("parse recorder baseline: %v", err)
		}
		if parsed.AdvisoryHistory.Status != models.BaselineAdvisoryIncomplete || parsed.AdvisoryHistory.Reason != "advisory_pagination_incomplete" {
			t.Fatalf("recorder advisory history = %+v", parsed.AdvisoryHistory)
		}
	})

	t.Run("fallback filtered collision and partial flags", func(t *testing.T) {
		metaPkg := pkg
		metaPkg.Source = "linux-meta-6.8"
		recFiltered := newBaselineOSVRecorder(&scanTestEmptyOSV{}, nil, true)
		_, err := recFiltered.QueryBatch(context.Background(), []models.PackageInfo{metaPkg})
		if err != nil {
			t.Fatalf("filtered query: %v", err)
		}
		facts := scanTestBaselineFacts(now, "fallback-host")
		facts.Packages = []models.PackageInfo{pkg}
		cfg := baselineAdvisoryConfig{SourceNames: []string{"osv"}, LiveOSV: true}
		if got := advisoryIncompleteReason(recFiltered.evaluation(), facts, cfg); got != "filtered_or_unqueried_packages" {
			t.Fatalf("filtered fallback reason = %q", got)
		}
		otherArch := pkg
		otherArch.Arch = "arm64"
		recCollision := newBaselineOSVRecorder(&scanTestEmptyOSV{}, nil, true)
		if _, err := recCollision.QueryBatch(context.Background(), []models.PackageInfo{pkg, otherArch}); err != nil {
			t.Fatalf("collision query: %v", err)
		}
		if got := advisoryIncompleteReason(recCollision.evaluation(), facts, cfg); got != "package_key_collision" {
			t.Fatalf("collision fallback reason = %q", got)
		}
		partial := &scanTestPlainOSV{out: map[string][]analyzer.Vulnerability{
			"openssl@1.0": {{ID: "CVE-2026-6001", FixUnknown: true, Summary: "partial", Severity: models.SeverityHigh}},
		}}
		recPartial := newBaselineOSVRecorder(partial, nil, true)
		if _, err := recPartial.QueryBatch(context.Background(), []models.PackageInfo{pkg}); err != nil {
			t.Fatalf("partial query: %v", err)
		}
		if got := advisoryIncompleteReason(recPartial.evaluation(), facts, cfg); got != "advisory_partial_record" {
			t.Fatalf("partial fallback reason = %q", got)
		}
	})
}

func TestScanBaselineCLIFlagValidationAndHardReadErrors(t *testing.T) {
	now := scanTestBaselineTime()
	facts := scanTestBaselineFacts(now, "cli-baseline-host")
	makeDeps := func() scanDeps {
		return scanDeps{
			localOS:      "linux",
			collectLocal: func(context.Context, collectors.Options) models.SnapshotFacts { return facts },
			osvFactory: func(uint16, *analyzer.OfflineBundle, bool, time.Duration) analyzer.OSVQuerier {
				return &scanTestEmptyOSV{}
			},
			readMachineID: func() string { return scanTestMachineID },
			now:           func() time.Time { return now },
		}
	}
	invalidArgs := [][]string{
		{"--offline", "--baseline", ""},
		{"--offline", "--baseline", "   "},
		{"--offline", "--baseline", "dir/"},
		{"--offline", "--baseline", "."},
		{"--offline", "--write-baseline", ""},
		{"--offline", "--write-baseline", "dir/.."},
	}
	for _, args := range invalidArgs {
		var out, errOut bytes.Buffer
		app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
		if code := app.cmdScanWithDeps(args, globalFlags{}, makeDeps()); code != 2 {
			t.Fatalf("args %v exit=%d stderr=%q, want 2", args, code, errOut.String())
		}
	}
	dir := t.TempDir()
	outPath := filepath.Join(dir, "cli-baseline.json")
	missingPath := filepath.Join(dir, "missing.json")
	var out, errOut bytes.Buffer
	app := &cliApp{stdout: &out, stderr: &errOut, noColor: true}
	code := app.cmdScanWithDeps([]string{"--offline", "--baseline", missingPath, "--write-baseline", outPath}, globalFlags{JSON: true}, makeDeps())
	if code != 0 {
		t.Fatalf("valid baseline flags exit=%d stderr=%s", code, errOut.String())
	}
	var brief SecurityBrief
	if err := json.Unmarshal(out.Bytes(), &brief); err != nil {
		t.Fatalf("decode cli baseline brief: %v", err)
	}
	if brief.Baseline == nil || brief.Baseline.HistoryReason != "baseline_absent" {
		t.Fatalf("cli baseline result = %+v", brief.Baseline)
	}
	if _, present, err := readScanBaselineFile(outPath); err != nil || !present {
		t.Fatalf("cli did not write baseline: err=%v present=%v", err, present)
	}
	if runtime.GOOS != "windows" {
		link := filepath.Join(dir, "baseline-link.json")
		if err := os.Symlink(outPath, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := scanTestRunLocalScan(t, now, scanTestBaselineFacts(now, "cli-baseline-host"),
			scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, BaselinePath: link}, nil, scanTestMachineID); err == nil {
			t.Fatal("runScan accepted symlink baseline path")
		}
	}
}

func TestScanBaselineRequiredCollectorRecomputation(t *testing.T) {
	now := scanTestBaselineTime()
	makeFacts := func(at time.Time) models.SnapshotFacts {
		f := scanTestBaselineFacts(at, "collector-recompute-host")
		f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 443, BindAddress: "0.0.0.0", Process: "nginx", Public: true}}
		return f
	}
	finding := scanTestBaselineFinding("fp-exposure-recompute", analyzer.RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, 443,
		map[string]any{"protocol": "tcp", "port": 443})
	base := scanTestBuildBaseline(t, now, makeFacts(now), []models.Finding{finding}, nil, false, nil, baselineAdvisoryEvaluation{})
	curr := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute)), []models.Finding{finding}, nil, false, nil, baselineAdvisoryEvaluation{})
	for i := range base.Findings {
		base.Findings[i].RequiredCollectors = []string{"firewall", "ports"}
	}
	for i := range curr.Findings {
		curr.Findings[i].RequiredCollectors = []string{"ports", "firewall"}
	}
	if comp := compareScanBaseline(base, curr, nil); comp.History != models.BaselineHistoryKnown || comp.Counts.Unchanged != 1 {
		t.Fatalf("reordered collector list compare = %+v", comp)
	}
	curr.Findings[0].RequiredCollectors = []string{"ports"}
	comp := compareScanBaseline(base, curr, nil)
	if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomplete_collector_coverage" {
		t.Fatalf("required collector mismatch = %+v", comp)
	}
}

func TestScanBaselineOverwriteRejectsCollectorCoverageRegression(t *testing.T) {
	now := scanTestBaselineTime()
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	opts := scanOptions{Offline: true, Top: 0, Timeout: 10 * time.Second, TLSMinVer: tls.VersionTLS12, WriteBaselinePath: path}
	seedFacts := scanTestBaselineFacts(now, "regress-host", "docker")
	if _, err := scanTestRunLocalScan(t, now, seedFacts, opts, nil, scanTestMachineID); err != nil {
		t.Fatalf("seed regression baseline: %v", err)
	}
	seedRaw, present, err := readScanBaselineFile(path)
	if err != nil || !present {
		t.Fatalf("read seeded baseline: %v present=%v", err, present)
	}
	cases := []struct {
		name   string
		status string
		absent bool
	}{
		{"skipped", models.CollectorStatusSkipped, false},
		{"unsupported", models.CollectorStatusUnsupported, false},
		{"absent", "", true},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			at := now.Add(time.Duration(i+1) * time.Minute)
			facts := scanTestBaselineFacts(at, "regress-host")
			if !tc.absent {
				facts.CollectorReports["docker"] = models.CollectorReport{Status: tc.status}
			}
			if _, err := scanTestRunLocalScan(t, at, facts, opts, nil, scanTestMachineID); err == nil || !strings.Contains(err.Error(), "collector coverage regressed") {
				t.Fatalf("overwrite error = %v, want collector coverage regression refusal", err)
			}
			raw, _, err := readScanBaselineFile(path)
			if err != nil || !bytes.Equal(raw, seedRaw) {
				t.Fatalf("regressed scan modified authoritative baseline: err=%v", err)
			}
		})
	}
}

func TestScanBaselineOverwriteRejectsInvalidBundleHistory(t *testing.T) {
	now := scanTestBaselineTime()
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	bundle := scanTestParseBundle(t, now.Add(-time.Hour),
		scanTestBundleAdvisory("CVE-2026-8101", "unrelated", "9.9.9", "Ubuntu:24.04"),
		scanTestBundleAdvisory("CVE-2026-8102", "unrelated", "9.9.9", "Ubuntu:24.04"))
	factsAt := func(at time.Time) models.SnapshotFacts {
		f := scanTestBaselineFacts(at, "bundle-overwrite-host")
		f.Packages = []models.PackageInfo{pkg}
		return f
	}
	buildAt := func(at time.Time) models.ScanBaseline {
		return scanTestBuildBaseline(t, at, factsAt(at), nil, []string{"offline_bundle"}, false, bundle,
			scanTestAdvisoryEval(false, []string{"offline_bundle"}))
	}
	base := buildAt(now)
	if !baselineIsAuthoritative(base) {
		t.Fatal("valid bundle baseline is not authoritative")
	}
	existingRaw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal authoritative baseline: %v", err)
	}
	if err := validateBaselineOverwrite(existingRaw, buildAt(now.Add(time.Minute))); err != nil {
		t.Fatalf("valid overwrite refused: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*models.ScanBaselineAdvisorySource)
	}{
		{"unusable", func(s *models.ScanBaselineAdvisorySource) { s.BundleUsable = 0 }},
		{"untimestamped", func(s *models.ScanBaselineAdvisorySource) { s.BundleGeneratedAt = nil }},
		{"missing digest", func(s *models.ScanBaselineAdvisorySource) { s.BundleCoverageDigest = "" }},
		{"uncovered host ecosystem", func(s *models.ScanBaselineAdvisorySource) { s.BundleEcosystems = []string{"Debian:12"} }},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			curr := buildAt(now.Add(time.Duration(i+1) * time.Minute))
			mutated := false
			for j := range curr.AdvisoryHistory.Sources {
				if curr.AdvisoryHistory.Sources[j].Source == "offline_bundle" {
					tc.mutate(&curr.AdvisoryHistory.Sources[j])
					mutated = true
				}
			}
			if !mutated {
				t.Fatal("offline_bundle source not found")
			}
			if baselineIsAuthoritative(curr) {
				t.Fatal("mutated bundle baseline considered authoritative")
			}
			if err := validateBaselineOverwrite(existingRaw, curr); err == nil {
				t.Fatal("invalid bundle history overwrote authoritative baseline")
			}
		})
	}
}

func TestScanBaselineMalformedNestedArraysAndCorpusMetadata(t *testing.T) {
	now := scanTestBaselineTime()
	pkg := models.PackageInfo{Name: "openssl", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}
	vuln := analyzer.Vulnerability{ID: "CVE-2026-9001", Summary: "nested advisory", Severity: models.SeverityHigh, Aliases: []string{"CVE-2026-9001", "GHSA-9001"}}
	bundle := scanTestParseBundle(t, now, scanTestBundleAdvisory("CVE-2026-9001", "openssl", "2.0", "Ubuntu:24.04"))
	facts := scanTestBaselineFacts(now, "nested-host")
	facts.Packages = []models.PackageInfo{pkg}
	finding := scanTestBaselineFinding("fp-nested", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
		map[string]any{"package": "openssl", "version": "1.0", "arch": "amd64", "ecosystem": "Ubuntu:24.04"}, "CVE-2026-9001")
	sources := []string{"offline_bundle", "osv"}
	base := scanTestBuildBaseline(t, now, facts, []models.Finding{finding}, sources, true, bundle,
		scanTestAdvisoryEval(true, sources, scanTestOSVOutcome(pkg, vuln)))
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatalf("marshal nested baseline: %v", err)
	}
	if _, err := parseScanBaselineJSON(raw); err != nil {
		t.Fatalf("parse valid nested baseline: %v", err)
	}
	offlineSource := func(m map[string]any) map[string]any {
		ah := m["advisory_history"].(map[string]any)
		for _, item := range ah["sources"].([]any) {
			src := item.(map[string]any)
			if src["source"] == "offline_bundle" {
				return src
			}
		}
		t.Fatal("offline_bundle source not found")
		return nil
	}
	firstFinding := func(m map[string]any) map[string]any {
		return m["findings"].([]any)[0].(map[string]any)
	}
	firstKnown := func(m map[string]any) map[string]any {
		ah := m["advisory_history"].(map[string]any)
		return ah["known_advisories"].([]any)[0].(map[string]any)
	}
	cases := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"bundle ids null element", func(m map[string]any) { offlineSource(m)["bundle_advisory_ids"] = []any{nil} }},
		{"bundle ids blank", func(m map[string]any) { offlineSource(m)["bundle_advisory_ids"] = []any{"  "} }},
		{"bundle ids null array", func(m map[string]any) { offlineSource(m)["bundle_advisory_ids"] = nil }},
		{"bundle ecosystems null element", func(m map[string]any) { offlineSource(m)["bundle_ecosystems"] = []any{nil} }},
		{"bundle ecosystems blank", func(m map[string]any) { offlineSource(m)["bundle_ecosystems"] = []any{""} }},
		{"aliases null element", func(m map[string]any) { firstKnown(m)["aliases"] = []any{nil} }},
		{"aliases blank", func(m map[string]any) { firstKnown(m)["aliases"] = []any{"\t"} }},
		{"cve ids null element", func(m map[string]any) { firstFinding(m)["cve_ids"] = []any{nil} }},
		{"cve ids blank", func(m map[string]any) { firstFinding(m)["cve_ids"] = []any{" "} }},
		{"required collectors null element", func(m map[string]any) { firstFinding(m)["required_collectors"] = []any{nil} }},
		{"required collectors blank", func(m map[string]any) { firstFinding(m)["required_collectors"] = []any{" "} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var m map[string]any
			if err := json.Unmarshal(raw, &m); err != nil {
				t.Fatalf("unmarshal baseline: %v", err)
			}
			tc.mutate(m)
			mutated, err := json.Marshal(m)
			if err != nil {
				t.Fatalf("marshal mutated baseline: %v", err)
			}
			if _, err := parseScanBaselineJSON(mutated); err == nil || baselineFailureReason(err) != "malformed_baseline" {
				t.Fatalf("parse mutated baseline error = %v, want malformed_baseline", err)
			}
		})
	}

	t.Run("identical digest requires consistent corpus metadata", func(t *testing.T) {
		corpusBundle := scanTestParseBundle(t, now.Add(-time.Hour),
			scanTestBundleAdvisory("CVE-2026-9101", "unrelated", "9.9.9", "Ubuntu:24.04"),
			scanTestBundleAdvisory("CVE-2026-9102", "unrelated", "9.9.9", "Ubuntu:24.04"))
		bundleFacts := func(at time.Time) models.SnapshotFacts {
			f := scanTestBaselineFacts(at, "corpus-host")
			f.Packages = []models.PackageInfo{pkg}
			return f
		}
		buildAt := func(at time.Time) models.ScanBaseline {
			return scanTestBuildBaseline(t, at, bundleFacts(at), nil, []string{"offline_bundle"}, false, corpusBundle,
				scanTestAdvisoryEval(false, []string{"offline_bundle"}))
		}
		corpusBase := buildAt(now)
		if comp := compareScanBaseline(corpusBase, buildAt(now.Add(time.Minute)), corpusBundle); comp.History != models.BaselineHistoryKnown {
			t.Fatalf("consistent bundle compare = %+v", comp)
		}
		mutCases := []struct {
			name   string
			mutate func(*models.ScanBaselineAdvisorySource)
		}{
			{"usable mismatch", func(s *models.ScanBaselineAdvisorySource) { s.BundleUsable = 1 }},
			{"ecosystem mismatch", func(s *models.ScanBaselineAdvisorySource) { s.BundleEcosystems = []string{"Ubuntu:24.04", "Debian:12"} }},
			{"advisory ids mismatch", func(s *models.ScanBaselineAdvisorySource) { s.BundleAdvisoryIDs = []string{"CVE-2026-9999"} }},
			{"advisory ids missing", func(s *models.ScanBaselineAdvisorySource) { s.BundleAdvisoryIDs = nil }},
		}
		for i, tc := range mutCases {
			t.Run(tc.name, func(t *testing.T) {
				curr := buildAt(now.Add(time.Duration(i+2) * time.Minute))
				mutated := false
				for j := range curr.AdvisoryHistory.Sources {
					if curr.AdvisoryHistory.Sources[j].Source == "offline_bundle" {
						tc.mutate(&curr.AdvisoryHistory.Sources[j])
						mutated = true
					}
				}
				if !mutated {
					t.Fatal("offline_bundle source not found")
				}
				comp := compareScanBaseline(corpusBase, curr, corpusBundle)
				if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
					t.Fatalf("mutated corpus metadata compare = %+v", comp)
				}
			})
		}
	})
}

func TestScanBaselineFirewallDefaultAllowNotDeterioration(t *testing.T) {
	now := scanTestBaselineTime()
	makeFacts := func(at time.Time, defaultInbound string) models.SnapshotFacts {
		f := scanTestBaselineFacts(at, "firewall-host")
		f.Firewall = models.FirewallPosture{Backend: "ufw", Active: true, DefaultInbound: defaultInbound, Rules: []models.FirewallRule{}}
		f.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 6379, BindAddress: "0.0.0.0", Process: "redis", Public: true}}
		return f
	}
	sensitive := scanTestBaselineFinding("fp-firewall-6379", analyzer.RuleExposureSensitive, models.CategoryExposure, models.SeverityCritical, 6379,
		map[string]any{"protocol": "tcp", "port": 6379})
	base := scanTestBuildBaseline(t, now, makeFacts(now, "allow"), nil, nil, false, nil, baselineAdvisoryEvaluation{})
	curr := scanTestBuildBaseline(t, now.Add(time.Minute), makeFacts(now.Add(time.Minute), "allow"), []models.Finding{sensitive}, nil, false, nil, baselineAdvisoryEvaluation{})
	comp := compareScanBaseline(base, curr, nil)
	if comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "unprovable_regression_cause" {
		t.Fatalf("unchanged default-allow firewall = %+v, want unprovable_regression_cause", comp)
	}
	baseDeny := scanTestBuildBaseline(t, now, makeFacts(now, "deny"), nil, nil, false, nil, baselineAdvisoryEvaluation{})
	comp = compareScanBaseline(baseDeny, curr, nil)
	if comp.History != models.BaselineHistoryKnown || comp.Counts.GenuineRegressions != 1 {
		t.Fatalf("deny to allow firewall transition = %+v, want genuine_regressions", comp)
	}
}

func TestScanBaselineToxicDockerRequiresContainerPortOwnership(t *testing.T) {
	now := scanTestBaselineTime()
	c1 := models.DockerContainer{ID: "c1", Name: "web", Image: "nginx", State: "running", Privileged: true}
	c2 := models.DockerContainer{ID: "c2", Name: "other", Image: "redis", State: "running"}
	finding := scanTestBaselineFinding("fp-toxic-owned", analyzer.RuleToxicPublicDocker, models.CategoryToxicCombo, models.SeverityCritical, 8080,
		map[string]any{"port": 8080, "protocol": "tcp", "container": "web", "container_id": "c1", "image": "nginx", "privileged": true})
	cases := []struct {
		name string
		port models.ListeningSocket
	}{
		{"other container owns port", models.ListeningSocket{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "c2", ContainerName: "other"}},
		{"host process owns port", models.ListeningSocket{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Process: "nginx", Public: true}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			at := now.Add(time.Duration(i+1) * time.Minute)
			facts := scanTestBaselineFacts(at, "ownership-host", "docker")
			facts.Docker.Containers = []models.DockerContainer{c1, c2}
			facts.Ports = []models.ListeningSocket{tc.port}
			bad := scanTestBuildBaseline(t, at, facts, []models.Finding{finding}, nil, false, nil, baselineAdvisoryEvaluation{})
			if err := validateScanBaselineStructure(bad); err == nil || baselineFailureReason(err) != "malformed_baseline" {
				t.Fatalf("ownership validation error = %v, want malformed_baseline", err)
			}
			validFacts := scanTestBaselineFacts(now, "ownership-host", "docker")
			validFacts.Docker.Containers = []models.DockerContainer{c1, c2}
			validFacts.Ports = []models.ListeningSocket{{Protocol: "tcp", Port: 8080, BindAddress: "0.0.0.0", Public: true, ContainerID: "c1", ContainerName: "web"}}
			validBase := scanTestBuildBaseline(t, now, validFacts, nil, nil, false, nil, baselineAdvisoryEvaluation{})
			if comp := compareScanBaseline(validBase, bad, nil); comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "malformed_baseline" {
				t.Fatalf("ownership compare = %+v, want malformed_baseline", comp)
			}
		})
	}
}

func TestScanBaselineEffectiveEcosystemAndCaseKeyRegressions(t *testing.T) {
	now := scanTestBaselineTime()
	bundle2204 := scanTestParseBundle(t, now.Add(-time.Hour),
		scanTestBundleAdvisory("CVE-2026-2204", "openssl", "3.0.2-0ubuntu1", "Ubuntu:22.04"))
	facts2404 := scanTestBaselineFacts(now, "eco-host")
	facts2404.Host.Distro = "ubuntu"
	facts2404.Host.DistroVersion = "24.04"
	facts2404.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}

	res := buildScanBaseline(scanBaselineBuildInput{
		Now:              now,
		Mode:             "local",
		ObservedHostname: "eco-host",
		MachineIDRaw:     scanTestMachineID,
		Facts:            facts2404,
		Policy:           models.Policy{EnableOSV: true, CertWarnDays: 30, CertHighDays: 7, ComplianceBaseline: models.BaselineStandard},
		Advisory:         scanTestAdvisoryEval(false, []string{"offline_bundle"}),
		Bundle:           bundle2204,
		SourceNames:      []string{"offline_bundle"},
	})
	if len(res.Baseline.Inventory.Packages) != 1 || res.Baseline.Inventory.Packages[0].Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("effective package ecosystem = %+v, want Ubuntu:24.04", res.Baseline.Inventory.Packages)
	}
	if baselineIsAuthoritative(res.Baseline) {
		t.Fatal("Ubuntu 24.04 scan against 22.04-only bundle must not be authoritative")
	}
	if comp := compareScanBaseline(res.Baseline, res.Baseline, bundle2204); comp.History != models.BaselineHistoryUnknown || comp.HistoryReason != "incomparable_advisory_sources" {
		t.Fatalf("Ubuntu 24.04 vs 22.04 bundle compare = %+v, want incomparable_advisory_sources", comp)
	}

	validFacts := scanTestBaselineFacts(now, "case-host")
	validFacts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Ecosystem: "Ubuntu:24.04", Manager: "dpkg"}}
	validBase := scanTestBuildBaseline(t, now, validFacts, nil, []string{"osv"}, true, nil, scanTestAdvisoryEval(true, []string{"osv"}))
	validBase.AdvisoryHistory.KnownAdvisories = []models.ScanBaselineAdvisoryRecord{{
		ID: "CVE-2026-1001", Package: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Ecosystem: "Ubuntu:24.04",
	}}
	raw, err := json.Marshal(validBase)
	if err != nil {
		t.Fatalf("marshal baseline: %v", err)
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil {
		t.Fatalf("unmarshal baseline: %v", err)
	}
	adv := obj["advisory_history"].(map[string]any)
	known := adv["known_advisories"].([]any)
	known[0].(map[string]any)["Aliases"] = []any{nil}
	mutated, err := json.Marshal(obj)
	if err != nil {
		t.Fatalf("marshal mutated: %v", err)
	}
	if _, err := parseScanBaselineJSON(mutated); err == nil || baselineFailureReason(err) != "malformed_baseline" {
		t.Fatalf("case-variant Aliases:[null] error = %v, want malformed_baseline", err)
	}

	machineIDCalls := 0
	_, err = runScan(context.Background(), scanOptions{Offline: true, Top: 3, Timeout: 5 * time.Second}, scanDeps{
		localOS: "linux",
		now:     func() time.Time { return now },
		collectLocal: func(_ context.Context, _ collectors.Options) models.SnapshotFacts {
			return scanTestBaselineFacts(now, "no-baseline-host")
		},
		readMachineID: func() string {
			machineIDCalls++
			return scanTestMachineID
		},
	})
	if err != nil {
		t.Fatalf("runScan without baseline flags: %v", err)
	}
	if machineIDCalls != 0 {
		t.Fatalf("readMachineID called %d times without baseline flags, want 0", machineIDCalls)
	}

	script := buildRemoteScanScriptWithOptions(false, true)
	if !strings.Contains(script, "cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true; printf '\\n'; printf '%s\\n' '===VF_SECTION:OS_RELEASE==='") {
		t.Fatalf("remote scan script missing newline after fallback machine-id: %s", script)
	}
	if !strings.Contains(script, "cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true; printf '\\n'; printf '%s\\n' '===VF_AGENT_JSON==='") {
		t.Fatalf("remote scan script missing newline after agent machine-id: %s", script)
	}

	// Duplicate keys and non-canonical case keys must be rejected across the entire JSON document.
	dupJSON := strings.Replace(string(raw), `"status":"complete"`, `"status":"failed","Status":"complete"`, 1)
	if _, err := parseScanBaselineJSON([]byte(dupJSON)); err == nil || baselineFailureReason(err) != "malformed_baseline" {
		t.Fatalf("case-shadow Status override error = %v, want malformed_baseline", err)
	}
	repeatKeyJSON := strings.Replace(string(raw), `"known_advisories":[`, `"known_advisories":[{"id":"CVE-1","package":"x","aliases":[null]}],"known_advisories":[`, 1)
	if _, err := parseScanBaselineJSON([]byte(repeatKeyJSON)); err == nil || baselineFailureReason(err) != "malformed_baseline" {
		t.Fatalf("duplicate known_advisories key error = %v, want malformed_baseline", err)
	}

	// Literal "*" bundle ecosystem must not behave like empty wildcard ecosystem.
	starBundle := scanTestParseBundle(t, now.Add(-time.Hour),
		scanTestBundleAdvisory("CVE-2026-STAR", "openssl", "3.0.13-0ubuntu3", "*"))
	emptyEcoBundle := scanTestParseBundle(t, now.Add(-time.Hour),
		scanTestBundleAdvisory("CVE-2026-STAR", "openssl", "3.0.13-0ubuntu3", ""))
	starMeta := analyzeOfflineBundleMetadata(starBundle)
	emptyMeta := analyzeOfflineBundleMetadata(emptyEcoBundle)
	if starMeta.CoverageDigest == emptyMeta.CoverageDigest {
		t.Fatal("literal '*' and empty ecosystem produced identical bundle digest")
	}
	if bundleEcosystemCovers(starMeta.Ecosystems, "Ubuntu:24.04") {
		t.Fatalf("literal '*' ecosystem must not cover Ubuntu:24.04: %+v", starMeta.Ecosystems)
	}
	if !bundleEcosystemCovers(emptyMeta.Ecosystems, "Ubuntu:24.04") {
		t.Fatalf("empty wildcard ecosystem must cover Ubuntu:24.04: %+v", emptyMeta.Ecosystems)
	}

	// Missing arch on advisory/finding must not match amd64 inventory during structural validation.
	archMismatch := validBase
	archMismatch.AdvisoryHistory.KnownAdvisories = []models.ScanBaselineAdvisoryRecord{{
		ID: "CVE-2026-1001", Package: "openssl", Version: "3.0.13-0ubuntu3", Arch: "", Ecosystem: "Ubuntu:24.04",
	}}
	if err := validateScanBaselineStructure(archMismatch); err == nil || baselineFailureReason(err) != "malformed_baseline" {
		t.Fatalf("missing arch mismatch error = %v, want malformed_baseline", err)
	}

	// Empty raw ecosystem on dpkg host package CVE finding must normalize to effective Ubuntu:24.04 ecosystem.
	dpkgFacts := scanTestBaselineFacts(now, "dpkg-eco-host")
	dpkgFacts.Host.Distro = "ubuntu"
	dpkgFacts.Host.DistroVersion = "24.04"
	dpkgFacts.Packages = []models.PackageInfo{{Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Ecosystem: "", Manager: "dpkg"}}
	dpkgFinding := scanTestBaselineFinding("fp-dpkg-cve", analyzer.RuleCVEPackage, models.CategoryCVE, models.SeverityHigh, 0,
		map[string]any{"package": "openssl", "version": "3.0.13-0ubuntu3", "arch": "amd64", "ecosystem": ""})
	dpkgFinding.CVEIDs = []string{"CVE-2026-5555"}
	dpkgEval := baselineAdvisoryEvaluation{
		Called: true,
		Report: analyzer.OSVBatchReport{
			OSVEvaluated: true,
			PerPackage: []analyzer.OSVPackageAdvisoryOutcome{{
				Name: "openssl", Version: "3.0.13-0ubuntu3", Arch: "amd64", Ecosystem: "Ubuntu:24.04",
				Vulns: []analyzer.Vulnerability{{ID: "CVE-2026-5555", Severity: models.SeverityHigh}},
			}},
		},
	}
	dpkgRes := buildScanBaseline(scanBaselineBuildInput{
		Now: now, Mode: "local", ObservedHostname: "dpkg-eco-host", MachineIDRaw: scanTestMachineID,
		Facts: dpkgFacts, Findings: []models.Finding{dpkgFinding},
		Policy:      models.Policy{EnableOSV: true, CertWarnDays: 30, CertHighDays: 7, ComplianceBaseline: models.BaselineStandard},
		Advisory:    dpkgEval,
		SourceNames: []string{"osv"},
		LiveOSV:     true,
	})
	if err := validateScanBaselineStructure(dpkgRes.Baseline); err != nil {
		t.Fatalf("dpkg empty raw ecosystem baseline failed validation: %v", err)
	}
	if len(dpkgRes.Baseline.Findings) != 1 || dpkgRes.Baseline.Findings[0].Ecosystem != "Ubuntu:24.04" {
		t.Fatalf("dpkg finding ecosystem = %+v, want Ubuntu:24.04", dpkgRes.Baseline.Findings)
	}

	// Unicode case-folding key (U+017F long s) must be rejected.
	longSJSON := strings.Replace(string(raw), `"status":"complete"`, `"status":"failed","\u017ftatus":"complete"`, 1)
	if _, err := parseScanBaselineJSON([]byte(longSJSON)); err == nil || baselineFailureReason(err) != "malformed_baseline" {
		t.Fatalf("unicode fold key error = %v, want malformed_baseline", err)
	}

	// Stored wildcard "*" vs "literal:*" must not collapse during bundle comparability checks.
	if baselineBundleEcosystemsEqual([]string{"*"}, []string{"literal:*"}) {
		t.Fatal("stored '*' and 'literal:*' must not be considered equal")
	}

	// Missing or null container posture boolean must be rejected by strict JSON parsing.
	containerFacts := scanTestBaselineFacts(now, "container-bool-host", "docker")
	containerFacts.Docker.Containers = []models.DockerContainer{{ID: "c1", Name: "web", Image: "nginx", State: "running"}}
	containerBase := scanTestBuildBaseline(t, now, containerFacts, nil, nil, false, nil, baselineAdvisoryEvaluation{})
	containerRaw, err := json.Marshal(containerBase)
	if err != nil {
		t.Fatalf("marshal container baseline: %v", err)
	}
	var cObj map[string]any
	if err := json.Unmarshal(containerRaw, &cObj); err != nil {
		t.Fatalf("unmarshal container baseline: %v", err)
	}
	cList := cObj["inventory"].(map[string]any)["containers"].([]any)
	delete(cList[0].(map[string]any), "privileged")
	missingBoolRaw, err := json.Marshal(cObj)
	if err != nil {
		t.Fatalf("marshal missing bool: %v", err)
	}
	if _, err := parseScanBaselineJSON(missingBoolRaw); err == nil || baselineFailureReason(err) != "malformed_baseline" {
		t.Fatalf("missing container privileged boolean error = %v, want malformed_baseline", err)
	}
}
