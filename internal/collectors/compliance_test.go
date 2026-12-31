package collectors

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestCollectAllIncludesComplianceInBothModes(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, mode := range []string{models.SnapshotModeFull, models.SnapshotModeFast} {
		facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond, Mode: mode})
		var found *models.CollectorStatus
		for i := range facts.Collectors {
			if facts.Collectors[i].Name == "compliance" {
				found = &facts.Collectors[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("mode %q: compliance collector did not run", mode)
		}
		if found.OK && facts.Compliance == nil {
			t.Fatalf("mode %q: compliance collector OK but Compliance is nil", mode)
		}
		if !found.OK && facts.Compliance != nil {
			t.Fatalf("mode %q: compliance collector failed but Compliance is non-nil", mode)
		}
	}
}

func TestParseFIPSEnabled(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want bool
	}{
		{"1\n", true},
		{" 1 ", true},
		{"0\n", false},
		{"2\n", false},
		{"", false},
		{"yes\n", false},
	}
	for _, tc := range cases {
		if got := ParseFIPSEnabled(tc.raw); got != tc.want {
			t.Errorf("ParseFIPSEnabled(%q) = %v, want %v", tc.raw, got, tc.want)
		}
	}
}

func TestParseCryptoPolicy(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want string
	}{
		{"\n\nDEFAULT\n", "DEFAULT"},
		{"  LEGACY  \n", "LEGACY"},
		{"FUTURE\nLEGACY\n", "FUTURE"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := ParseCryptoPolicy(tc.raw); got != tc.want {
			t.Errorf("ParseCryptoPolicy(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestDetectWeakSSHCryptoFromSshdT(t *testing.T) {
	t.Parallel()
	output := `port 22
ciphers aes256-ctr,3des-cbc,arcfour
macs hmac-sha2-512,hmac-md5
kexalgorithms curve25519-sha256,diffie-hellman-group14-sha1
hostkeyalgorithms rsa-sha2-512
`
	got := DetectWeakSSHCrypto(nil, nil, output)
	want := []string{
		"cipher:3des-cbc",
		"cipher:arcfour",
		"kex:diffie-hellman-group14-sha1",
		"mac:hmac-md5",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DetectWeakSSHCrypto = %v, want %v", got, want)
	}
}

func TestDetectWeakSSHCryptoFromConfigInclude(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"/etc/ssh/sshd_config": `# weak demo
Ciphers AES256-CTR,blowfish-cbc
Include /etc/ssh/sshd_config.d/*.conf
KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1
`,
		"/etc/ssh/sshd_config.d/50-crypto.conf": "MACs hmac-md5,hmac-sha2-256\n",
	}
	got := DetectWeakSSHCrypto(files, []string{"/etc/ssh/sshd_config"}, "")
	want := []string{
		"cipher:blowfish-cbc",
		"kex:diffie-hellman-group1-sha1",
		"mac:hmac-md5",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("DetectWeakSSHCrypto = %v, want %v", got, want)
	}
}

func TestDetectWeakSSHCryptoStrongAlgorithms(t *testing.T) {
	t.Parallel()
	output := `ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
macs hmac-sha2-512,hmac-sha2-256
kexalgorithms curve25519-sha256,mlkem768x25519-sha256
`
	if got := DetectWeakSSHCrypto(nil, nil, output); len(got) != 0 {
		t.Fatalf("DetectWeakSSHCrypto = %v, want no weak algorithms", got)
	}
}

func TestDetectWeakSSHCryptoDeduplicates(t *testing.T) {
	t.Parallel()
	output := "ciphers 3des-cbc,3DES-CBC\n"
	got := DetectWeakSSHCrypto(nil, nil, output)
	if !reflect.DeepEqual(got, []string{"cipher:3des-cbc"}) {
		t.Fatalf("DetectWeakSSHCrypto = %v, want [cipher:3des-cbc]", got)
	}
}

func TestDetectWeakSSHCryptoNegatedModifiers(t *testing.T) {
	t.Parallel()
	files := map[string]string{
		"/etc/ssh/sshd_config": "Ciphers -3des-cbc,-aes128-cbc,+aes256-gcm@openssh.com\nMACs -hmac-sha1\n",
	}
	if got := DetectWeakSSHCrypto(files, []string{"/etc/ssh/sshd_config"}, ""); len(got) != 0 {
		t.Fatalf("negated weak algorithms flagged: %v", got)
	}
}

func TestParseAuditdConfig(t *testing.T) {
	t.Parallel()
	raw := `# auditd configuration
log_file = /var/log/audit/audit.log
max_log_file_action = ROTATE
space_left_action = SYSLOG
# space_left_action = IGNORE
`
	maxLog, spaceLeft := ParseAuditdConfig(raw)
	if maxLog != "ROTATE" {
		t.Errorf("max_log_file_action = %q, want ROTATE", maxLog)
	}
	if spaceLeft != "SYSLOG" {
		t.Errorf("space_left_action = %q, want SYSLOG", spaceLeft)
	}
}

func TestCountAuditRules(t *testing.T) {
	t.Parallel()
	auditctlOutput := `No rules
-a always,exit -F arch=b64 -S execve -k exec
-w /etc/passwd -p wa -k passwd
# a comment

-D
-b 8192
-e 2
-f 2
-r 100
-i
-c
--backlog_wait_time 60000
`
	if got := CountAuditRules(auditctlOutput); got != 2 {
		t.Fatalf("CountAuditRules(auditctl) = %d, want 2", got)
	}

	rulesFile := `# rules.d file
-D
-b 8192
-a always,exit -F arch=b64 -S mount -k mount
-w /etc/shadow -p wa -k shadow
`
	if got := CountAuditRules(rulesFile); got != 2 {
		t.Fatalf("CountAuditRules(rules.d) = %d, want 2", got)
	}

	if got := CountAuditRules("No rules\n\n# nothing\n-D\n"); got != 0 {
		t.Fatalf("CountAuditRules(empty) = %d, want 0", got)
	}
}

func TestParseSysctlInt(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw  string
		want *int
	}{
		{"2\n", intPtr(2)},
		{" 0 \n", intPtr(0)},
		{"1", intPtr(1)},
		{"", nil},
		{"abc\n", nil},
	}
	for _, tc := range cases {
		got := ParseSysctlInt(tc.raw)
		if tc.want == nil {
			if got != nil {
				t.Errorf("ParseSysctlInt(%q) = %v, want nil", tc.raw, *got)
			}
			continue
		}
		if got == nil || *got != *tc.want {
			t.Errorf("ParseSysctlInt(%q) = %v, want %d", tc.raw, got, *tc.want)
		}
	}
}

func intPtr(v int) *int { return &v }

func TestParseMACStatus(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name         string
		appArmor     string
		selinuxForce string
		selinuxConf  string
		wantFW       string
		wantMode     string
	}{
		{"selinux enforcing wins", "Y", "1", "", "selinux", "enforcing"},
		{"selinux permissive wins", "Y", "0", "", "selinux", "permissive"},
		{"apparmor Y", "Y", "", "", "apparmor", "enforcing"},
		{"apparmor lowercase y", "y", "", "", "apparmor", "enforcing"},
		{"apparmor 1", "1", "", "", "apparmor", "enforcing"},
		{"apparmor true", "true", "", "", "apparmor", "enforcing"},
		{"config disabled", "N", "", "SELINUX=disabled\n", "selinux", "disabled"},
		{"config permissive without kernel enforce", "", "", "SELINUX=permissive\n", "selinux", "disabled"},
		{"config enforcing without kernel enforce", "", "", "# comment\nSELINUX=enforcing\n", "selinux", "disabled"},
		{"default none", "", "", "", "none", "disabled"},
	}
	for _, tc := range cases {
		fw, mode := ParseMACStatus(tc.appArmor, tc.selinuxForce, tc.selinuxConf)
		if fw != tc.wantFW || mode != tc.wantMode {
			t.Errorf("%s: ParseMACStatus = (%q, %q), want (%q, %q)",
				tc.name, fw, mode, tc.wantFW, tc.wantMode)
		}
	}
}

func TestParseExtraUID0Accounts(t *testing.T) {
	t.Parallel()
	passwd := `root:x:0:0:root:/root:/bin/bash
toor:x:0:0:toor:/root:/bin/sh
alice:x:1000:1000::/home/alice:/bin/bash
admin:x:0:0::/home/admin:/bin/bash
toor2:x:0:0::/home/toor2:/bin/bash
malformed
`
	want := []string{"admin", "toor", "toor2"}
	if got := ParseExtraUID0Accounts(passwd); !reflect.DeepEqual(got, want) {
		t.Fatalf("ParseExtraUID0Accounts = %v, want %v", got, want)
	}
	if got := ParseExtraUID0Accounts(""); len(got) != 0 {
		t.Fatalf("ParseExtraUID0Accounts(empty) = %v, want empty", got)
	}
}

func TestCountEmptyPasswordAccounts(t *testing.T) {
	t.Parallel()
	shadow := `root:$6$rootHash:19000:0:99999:7:::
alice::19000:0:99999:7:::
bob:*:19000:0:99999:7:::
carol:!:19000:0:99999:7:::
dave:!!:19000:0:99999:7:::
eve:!$6$lockedHash:19000:0:99999:7:::
nopass::19000:0:99999:7:::
truncated:
malformed
`
	if got := CountEmptyPasswordAccounts(shadow); got != 2 {
		t.Fatalf("CountEmptyPasswordAccounts = %d, want 2 (alice, nopass)", got)
	}
	if got := CountEmptyPasswordAccounts(""); got != 0 {
		t.Fatalf("CountEmptyPasswordAccounts(empty) = %d, want 0", got)
	}
}

func TestParseLoginDefs(t *testing.T) {
	t.Parallel()
	raw := `# login.defs
PASS_MAX_DAYS 90
PASS_MIN_LEN 12
PASS_WARN_AGE 7
UMASK 022
`
	maxDays, minLen := ParseLoginDefs(raw)
	if maxDays != 90 || minLen != 12 {
		t.Fatalf("ParseLoginDefs = (%d, %d), want (90, 12)", maxDays, minLen)
	}

	if maxDays, minLen := ParseLoginDefs("PASS_MAX_DAYS abc\nPASS_MIN_LEN\n"); maxDays != 0 || minLen != 0 {
		t.Fatalf("ParseLoginDefs(invalid) = (%d, %d), want (0, 0)", maxDays, minLen)
	}
}

func TestDetectTimeSync(t *testing.T) {
	t.Parallel()
	services := []models.ServiceInfo{
		{Unit: "ssh.service", ActiveState: "active"},
		{Unit: "chronyd.service", ActiveState: "active", SubState: "running"},
	}
	active, name := DetectTimeSync(services)
	if !active || name != "chronyd" {
		t.Fatalf("DetectTimeSync = (%v, %q), want (true, chronyd)", active, name)
	}

	services = []models.ServiceInfo{{Unit: "ntp.service", ActiveState: "running"}}
	if active, name := DetectTimeSync(services); !active || name != "ntp" {
		t.Fatalf("DetectTimeSync = (%v, %q), want (true, ntp)", active, name)
	}

	services = []models.ServiceInfo{{Unit: "chronyd.service", ActiveState: "inactive"}}
	if active, name := DetectTimeSync(services); active || name != "" {
		t.Fatalf("DetectTimeSync = (%v, %q), want (false, \"\")", active, name)
	}
}

func TestDetectSSHKexAlgorithms(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		output  string
		files   map[string]string
		ordered []string
		want    []string
		wantPQC bool
	}{
		{
			name:    "sshd -T mlkem",
			output:  "kexalgorithms mlkem768x25519-sha256,curve25519-sha256\n",
			want:    []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			wantPQC: true,
		},
		{
			name:    "sshd -T sntrup",
			output:  "kexalgorithms sntrup761x25519-sha512,curve25519-sha256\n",
			want:    []string{"sntrup761x25519-sha512", "curve25519-sha256"},
			wantPQC: true,
		},
		{
			name:    "sshd -T classical only",
			output:  "kexalgorithms curve25519-sha256,diffie-hellman-group14-sha256\n",
			want:    []string{"curve25519-sha256", "diffie-hellman-group14-sha256"},
			wantPQC: false,
		},
		{
			name:    "sshd_config fallback",
			files:   map[string]string{"/etc/ssh/sshd_config": "KexAlgorithms +mlkem768x25519-sha256,curve25519-sha256\n"},
			ordered: []string{"/etc/ssh/sshd_config"},
			want:    []string{"mlkem768x25519-sha256", "curve25519-sha256"},
			wantPQC: true,
		},
		{
			name:    "sshd -T deduplicates and normalizes case",
			output:  "kexalgorithms curve25519-sha256,MLKEM768X25519-SHA256,mlkem768x25519-sha256\n",
			want:    []string{"curve25519-sha256", "mlkem768x25519-sha256"},
			wantPQC: true,
		},
		{
			name:    "sshd_config removal list stays unresolved",
			files:   map[string]string{"/etc/ssh/sshd_config": "KexAlgorithms -sntrup*,mlkem768x25519-sha256\n"},
			ordered: []string{"/etc/ssh/sshd_config"},
			want:    []string{},
			wantPQC: false,
		},
		{
			name:    "sshd_config equals assignment removal list stays unresolved",
			files:   map[string]string{"/etc/ssh/sshd_config": "KexAlgorithms = -sntrup*,mlkem768x25519-sha256\n"},
			ordered: []string{"/etc/ssh/sshd_config"},
			want:    []string{},
			wantPQC: false,
		},
		{
			name:    "sshd_config additive classical list stays unresolved",
			files:   map[string]string{"/etc/ssh/sshd_config": "KexAlgorithms +curve25519-sha256\n"},
			ordered: []string{"/etc/ssh/sshd_config"},
			want:    []string{},
			wantPQC: false,
		},
		{
			name:    "sshd_config caret classical list stays unresolved",
			files:   map[string]string{"/etc/ssh/sshd_config": "KexAlgorithms = ^curve25519-sha256\n"},
			ordered: []string{"/etc/ssh/sshd_config"},
			want:    []string{},
			wantPQC: false,
		},
	}
	for _, tc := range cases {
		got, pqc := DetectSSHKexAlgorithms(tc.files, tc.ordered, tc.output)
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: algorithms = %v, want %v", tc.name, got, tc.want)
		}
		if pqc != tc.wantPQC {
			t.Errorf("%s: pqc = %v, want %v", tc.name, pqc, tc.wantPQC)
		}
	}
	if weak := DetectWeakSSHCrypto(map[string]string{"/etc/ssh/sshd_config": "KexAlgorithms = +diffie-hellman-group1-sha1\n"}, []string{"/etc/ssh/sshd_config"}, ""); !reflect.DeepEqual(weak, []string{"kex:diffie-hellman-group1-sha1"}) {
		t.Errorf("additive weak kex detection = %v, want [kex:diffie-hellman-group1-sha1]", weak)
	}
}

func TestParseFapolicydConfig(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		raw            string
		wantPermissive bool
		wantIntegrity  string
	}{
		{
			name:           "enforcing sha256",
			raw:            "# fapolicyd config\npermissive = 0\nintegrity = sha256\n",
			wantPermissive: false,
			wantIntegrity:  "sha256",
		},
		{
			name:           "permissive true",
			raw:            "  permissive = 1  \n  integrity = size  \n",
			wantPermissive: true,
			wantIntegrity:  "size",
		},
		{
			name:           "case insensitive keys and values",
			raw:            "PERMISSIVE = YES\nINTEGRITY = NONE\n",
			wantPermissive: true,
			wantIntegrity:  "none",
		},
		{
			name:           "inline comments stripped",
			raw:            "permissive = 0 # enforce\nintegrity = sha256 # digest\n",
			wantPermissive: false,
			wantIntegrity:  "sha256",
		},
		{
			name:           "fully commented",
			raw:            "# permissive = 1\n# integrity = sha256\n",
			wantPermissive: false,
			wantIntegrity:  "",
		},
		{
			name:           "unknown integrity ignored",
			raw:            "permissive = 0\nintegrity = md5\n",
			wantPermissive: false,
			wantIntegrity:  "",
		},
	}
	for _, tc := range cases {
		permissive, integrity := ParseFapolicydConfig(tc.raw)
		if permissive != tc.wantPermissive || integrity != tc.wantIntegrity {
			t.Errorf("%s: ParseFapolicydConfig = (%v, %q), want (%v, %q)",
				tc.name, permissive, integrity, tc.wantPermissive, tc.wantIntegrity)
		}
	}
}

func TestResolveFapolicydPosture(t *testing.T) {
	t.Parallel()
	const conf = "permissive = 1\nintegrity = sha256\n"
	cases := []struct {
		name       string
		confRaw    string
		confExists bool
		active     bool
		unitKnown  bool
		wantMode   string
		wantIntegr string
	}{
		{"absent", "", false, false, false, "absent", ""},
		{"disabled with config", conf, true, false, false, "disabled", "sha256"},
		{"disabled unit known", "", false, false, true, "disabled", ""},
		{"permissive when active and permissive config", conf, true, true, true, "permissive", "sha256"},
		{"enforcing when active and permissive false", "permissive = 0\nintegrity = size\n", true, true, true, "enforcing", "size"},
		{"enforcing when active without config", "", false, true, true, "enforcing", ""},
	}
	for _, tc := range cases {
		mode, integrity := ResolveFapolicydPosture(tc.confRaw, tc.confExists, tc.active, tc.unitKnown)
		if mode != tc.wantMode || integrity != tc.wantIntegr {
			t.Errorf("%s: ResolveFapolicydPosture = (%q, %q), want (%q, %q)",
				tc.name, mode, integrity, tc.wantMode, tc.wantIntegr)
		}
	}
}

func TestParseAutoUpdates(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		apt     string
		dnf     string
		want    bool
		service string
	}{
		{
			name:    "apt enabled",
			apt:     `APT::Periodic::Unattended-Upgrade "1";` + "\n",
			want:    true,
			service: "unattended-upgrades",
		},
		{
			name: "apt disabled",
			apt:  `APT::Periodic::Unattended-Upgrade "0";` + "\n",
			want: false,
		},
		{
			name: "apt commented slash",
			apt:  `// APT::Periodic::Unattended-Upgrade "1";` + "\n",
			want: false,
		},
		{
			name: "apt commented hash",
			apt:  `#APT::Periodic::Unattended-Upgrade "1";` + "\n",
			want: false,
		},
		{
			name: "apt unrelated setting",
			apt:  `APT::Periodic::Update-Package-Lists "1";` + "\n",
			want: false,
		},
		{
			name:    "dnf apply_updates yes",
			dnf:     "[commands]\napply_updates = yes\n",
			want:    true,
			service: "dnf-automatic",
		},
		{
			name:    "dnf apply_updates true",
			dnf:     "apply_updates = true\n",
			want:    true,
			service: "dnf-automatic",
		},
		{
			name: "dnf apply_updates no",
			dnf:  "apply_updates = no\n",
			want: false,
		},
		{
			name: "dnf commented",
			dnf:  "# apply_updates = yes\n",
			want: false,
		},
		{
			name:    "apt takes precedence",
			apt:     `APT::Periodic::Unattended-Upgrade "1";` + "\n",
			dnf:     "apply_updates = yes\n",
			want:    true,
			service: "unattended-upgrades",
		},
	}
	for _, tc := range cases {
		got, service := ParseAutoUpdates(tc.apt, tc.dnf)
		if got != tc.want || service != tc.service {
			t.Errorf("%s: ParseAutoUpdates = (%v, %q), want (%v, %q)", tc.name, got, service, tc.want, tc.service)
		}
	}
}

func TestDetectSSHCryptoObservedFromSshdT(t *testing.T) {
	t.Parallel()
	complete := "ciphers aes256-ctr\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256\n"
	if !detectSSHCryptoObserved(nil, nil, complete, false, nil) {
		t.Fatal("complete sshd -T output must be observed")
	}
	if detectSSHCryptoObserved(nil, nil, complete, true, nil) {
		t.Fatal("truncated sshd -T output must not be observed")
	}
	missing := "ciphers aes256-ctr\nmacs hmac-sha2-256\n"
	if detectSSHCryptoObserved(nil, nil, missing, false, nil) {
		t.Fatal("sshd -T output missing kex must not be observed")
	}
	emptyFamily := "ciphers aes256-ctr\nmacs \nkexalgorithms curve25519-sha256\n"
	if detectSSHCryptoObserved(nil, nil, emptyFamily, false, nil) {
		t.Fatal("sshd -T output with empty family must not be observed")
	}
	modifier := "ciphers +aes256-ctr\nmacs hmac-sha2-256\nkexalgorithms curve25519-sha256\n"
	if detectSSHCryptoObserved(nil, nil, modifier, false, nil) {
		t.Fatal("modifier sshd -T list must not be observed")
	}
}

func TestDetectSSHCryptoObservedFromConfig(t *testing.T) {
	t.Parallel()
	root := defaultSSHConfigPath
	complete := map[string]string{
		root: "Ciphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n",
	}
	if !detectSSHCryptoObserved(complete, []string{root}, "", false, nil) {
		t.Fatal("complete explicit replacement lists must be observed")
	}
	for _, family := range []string{
		"Ciphers +aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n",
		"Ciphers -aes128-cbc\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n",
		"Ciphers ^aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n",
		"Ciphers aes256-ctr\nMACs hmac-sha2-256\n",
		"Ciphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms \n",
	} {
		if detectSSHCryptoObserved(map[string]string{root: family}, []string{root}, "", false, nil) {
			t.Fatalf("partial or modifier config marked observed: %q", family)
		}
	}

	matchConfig := map[string]string{
		root: "Ciphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\nMatch User foo\n",
	}
	if detectSSHCryptoObserved(matchConfig, []string{root}, "", false, nil) {
		t.Fatal("config with Match block must not be observed")
	}

	includeConfig := map[string]string{
		root:                                    "Ciphers aes256-ctr\nInclude /etc/ssh/sshd_config.d/*.conf\n",
		"/etc/ssh/sshd_config.d/10-crypto.conf": "MACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n",
	}
	if !detectSSHCryptoObserved(includeConfig, []string{root}, "", false, nil) {
		t.Fatal("config with readable include must be observed")
	}
	if detectSSHCryptoObserved(includeConfig, []string{root}, "", false, map[string]bool{
		"/etc/ssh/sshd_config.d/10-crypto.conf": true,
	}) {
		t.Fatal("config with unreadable include must not be observed")
	}
	unresolvedInclude := map[string]string{
		root: "Ciphers aes256-ctr\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\nInclude /etc/ssh/missing.conf\n",
	}
	if detectSSHCryptoObserved(unresolvedInclude, []string{root}, "", false, nil) {
		t.Fatal("config with unresolved include must not be observed")
	}

	modifierWeak := map[string]string{
		root: "Ciphers +3des-cbc\nMACs hmac-sha2-256\nKexAlgorithms curve25519-sha256\n",
	}
	if got := DetectWeakSSHCrypto(modifierWeak, []string{root}, ""); !reflect.DeepEqual(got, []string{"cipher:3des-cbc"}) {
		t.Fatalf("modifier weak detection = %v, want [cipher:3des-cbc]", got)
	}
	if detectSSHCryptoObserved(modifierWeak, []string{root}, "", false, nil) {
		t.Fatal("modifier weak config must still report observed=false")
	}
}

func TestCollectAuditRuleCountStatusObservedOnlyFromLiveAuditctl(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules.d")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatalf("mkdir rules dir: %v", err)
	}
	rule := "-a always,exit -F arch=b64 -S execve -k exec\n-D\n"
	if err := os.WriteFile(filepath.Join(rulesDir, "10-base.rules"), []byte(rule), 0o644); err != nil {
		t.Fatalf("write rules file: %v", err)
	}
	originalDir := auditRulesDir
	auditRulesDir = rulesDir
	defer func() { auditRulesDir = originalDir }()

	t.Run("on-disk rules fallback is not observed", func(t *testing.T) {
		emptyBin := filepath.Join(dir, "empty-bin")
		if err := os.MkdirAll(emptyBin, 0o755); err != nil {
			t.Fatalf("mkdir empty bin: %v", err)
		}
		originalBins := safeBinDirs
		safeBinDirs = []string{emptyBin}
		defer func() { safeBinDirs = originalBins }()

		count, auditRulesObserved := collectAuditRuleCountStatus(context.Background())
		if count != 1 {
			t.Fatalf("fallback rule count = %d, want 1", count)
		}
		if auditRulesObserved {
			t.Fatal("on-disk fallback must leave AuditRulesObserved false")
		}
	})

	t.Run("live auditctl output is observed", func(t *testing.T) {
		binDir := filepath.Join(dir, "live-bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatalf("mkdir live bin: %v", err)
		}
		script := "#!/bin/sh\necho '-a always,exit -F arch=b64 -S execve -k exec'\necho '-w /etc/shadow -p wa -k shadow'\n"
		if err := os.WriteFile(filepath.Join(binDir, "auditctl"), []byte(script), 0o755); err != nil {
			t.Fatalf("write fake auditctl: %v", err)
		}
		originalBins := safeBinDirs
		safeBinDirs = []string{binDir}
		defer func() { safeBinDirs = originalBins }()

		count, auditRulesObserved := collectAuditRuleCountStatus(context.Background())
		if count != 2 {
			t.Fatalf("live rule count = %d, want 2", count)
		}
		if !auditRulesObserved {
			t.Fatal("live auditctl -l must set AuditRulesObserved true")
		}
	})
}
