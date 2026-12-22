package collectors

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
)

func BenchmarkScrubSecrets(b *testing.B) {
	for _, tc := range []struct{ name, input string }{
		{"clean", "/usr/bin/nginx -g daemon off;"},
		{"secrets", "curl -H 'Authorization: Bearer abcdef1234567890' https://user:password@example.org/api?token=secret"},
	} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				ScrubSecrets(tc.input)
			}
		})
	}
}

func BenchmarkParseDpkgStatus(b *testing.B) {
	var data strings.Builder
	for i := range 500 {
		fmt.Fprintf(&data, "Package: libexample%d\nStatus: install ok installed\nPriority: optional\nSection: libs\nArchitecture: amd64\nVersion: 1.2.%d-1ubuntu1\nDepends: libc6 (>= 2.34)\nDescription: example library\n Extended description.\n\n", i, i)
	}
	raw := data.String()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		ParseDpkgStatus(raw, models.DockerContainer{})
	}
}

func BenchmarkParseDeletedSharedLibs(b *testing.B) {
	var data strings.Builder
	for i := range 1000 {
		suffix := ""
		if i%100 == 0 {
			suffix = " (deleted)"
		}
		start := 0x7f1020000000 + int64(i)*4096
		fmt.Fprintf(&data, "%x-%x r-xp 00001000 08:01 %d /usr/lib/x86_64-linux-gnu/libexample%d.so.1%s\n", start, start+4096, 10000+i, i, suffix)
	}
	raw := data.String()
	b.SetBytes(int64(len(raw)))
	b.ReportAllocs()
	for b.Loop() {
		ParseDeletedSharedLibs(strings.NewReader(raw))
	}
}

func TestParseOSRelease(t *testing.T) {
	content := `PRETTY_NAME="Ubuntu 24.04.1 LTS"
NAME="Ubuntu"
VERSION_ID="24.04"
VERSION="24.04.1 LTS (Noble Numbat)"
VERSION_CODENAME=noble
ID=ubuntu
ID_LIKE=debian
HOME_URL="https://www.ubuntu.com/"
`
	distro, version := ParseOSRelease(content)
	if distro != "ubuntu" {
		t.Fatalf("distro = %q, want ubuntu", distro)
	}
	if version != "24.04" {
		t.Fatalf("version = %q, want 24.04", version)
	}
}

func TestParseProcUptime(t *testing.T) {
	if got := ParseProcUptime("123456.78 987654.32\n"); got != 123456 {
		t.Fatalf("uptime = %d, want 123456", got)
	}
	if got := ParseProcUptime(""); got != 0 {
		t.Fatalf("uptime = %d, want 0", got)
	}
}

func TestIsPublicBind(t *testing.T) {
	cases := []struct {
		addr   string
		public bool
	}{
		{"0.0.0.0", true},
		{"*", true},
		{"::", true},
		{"[::]", true},
		{"0:0:0:0:0:0:0:0", true},
		{"203.0.113.10", true},
		{"2001:db8::1", true},
		{"127.0.0.1", false},
		{"127.0.0.53", false},
		{"127.1.2.3", false},
		{"::1", false},
		{"localhost", false},
		{"fe80::1", false},
		{"127.0.0.53%lo", false},
		{"100.123.163.1", false},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"100.128.0.1", true},
		{"fd7a:115c:a1e0::ad28:a302", false},
		{"fc00::1", false},
	}
	for _, tc := range cases {
		if got := IsPublicBind(tc.addr); got != tc.public {
			t.Errorf("IsPublicBind(%q) = %v, want %v", tc.addr, got, tc.public)
		}
	}
}

func TestParseSSOutput(t *testing.T) {
	output := `Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      4096   127.0.0.53%lo:53   0.0.0.0:*
tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*
tcp   LISTEN 0      4096   [::]:22             [::]:*       users:(("sshd",pid=1024,fd=4))
tcp   LISTEN 0      128    127.0.0.1:8080      0.0.0.0:*
tcp   LISTEN 0      128    *:80                *:*
tcp   LISTEN 0      4096   [::]:443            [::]:*       users:(("nginx",pid=2222,fd=6))
udp   UNCONN 0      0      0.0.0.0:68          0.0.0.0:*
tcp   LISTEN 0      4096   0.0.0.0:2375        0.0.0.0:*    users:(("dockerd",pid=999,fd=10))
tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*
`
	sockets := ParseSSOutput(output)
	if len(sockets) != 8 {
		t.Fatalf("got %d sockets, want 8: %+v", len(sockets), sockets)
	}

	loopback := findSocket(t, sockets, "tcp", "127.0.0.53", 53)
	if loopback.Public {
		t.Error("127.0.0.53:53 should not be public")
	}

	ipv6 := findSocket(t, sockets, "tcp", "::", 22)
	if !ipv6.Public {
		t.Error("[::]:22 should be public")
	}
	if ipv6.Process != "sshd" || ipv6.PID != 1024 {
		t.Errorf("process = %q pid = %d, want sshd/1024", ipv6.Process, ipv6.PID)
	}

	wildcard := findSocket(t, sockets, "tcp", "*", 80)
	if !wildcard.Public {
		t.Error("*:80 should be public")
	}

	docker := findSocket(t, sockets, "tcp", "0.0.0.0", 2375)
	if docker.Process != "dockerd" || docker.PID != 999 {
		t.Errorf("docker process = %q pid = %d", docker.Process, docker.PID)
	}

	udp := findSocket(t, sockets, "udp", "0.0.0.0", 68)
	if !udp.Public {
		t.Error("0.0.0.0:68 should be public")
	}

	private := findSocket(t, sockets, "tcp", "127.0.0.1", 8080)
	if private.Public {
		t.Error("127.0.0.1:8080 should not be public")
	}
}

func TestParseProcNet(t *testing.T) {
	tcp4 := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25236 1
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25237 1
   2: 00000000:1F91 0100007F:9C40 01 00000000:00000000 00:00000000 00000000     0        0 25238 1
`
	sockets := ParseProcNet(tcp4, "tcp", false)
	if len(sockets) != 2 {
		t.Fatalf("got %d tcp4 sockets, want 2: %+v", len(sockets), sockets)
	}
	any := findSocket(t, sockets, "tcp", "0.0.0.0", 22)
	if !any.Public {
		t.Error("0.0.0.0:22 should be public")
	}
	local := findSocket(t, sockets, "tcp", "127.0.0.1", 8080)
	if local.Public {
		t.Error("127.0.0.1:8080 should not be public")
	}

	tcp6 := `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 25239 1
`
	ipv6Sockets := ParseProcNet(tcp6, "tcp", true)
	if len(ipv6Sockets) != 1 {
		t.Fatalf("got %d tcp6 sockets, want 1", len(ipv6Sockets))
	}
	if s := findSocket(t, ipv6Sockets, "tcp", "::", 22); !s.Public {
		t.Error(":::22 should be public")
	}

	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 25240 1
`
	udpSockets := ParseProcNet(udp, "udp", false)
	if len(udpSockets) != 1 {
		t.Fatalf("got %d udp sockets, want 1", len(udpSockets))
	}
	if s := findSocket(t, udpSockets, "udp", "0.0.0.0", 53); !s.Public {
		t.Error("0.0.0.0:53 udp should be public")
	}
}

func TestParseProcNetInodeEnrichment(t *testing.T) {
	root := t.TempDir()
	pidDir := filepath.Join(root, "4321")
	if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("tailscaled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[98765]", filepath.Join(pidDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}

	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 98765 2
`
	sockets, inodes := parseProcNetWithInodes(udp, "udp", false)
	if len(sockets) != 1 || len(inodes) != 1 || inodes[0] != "98765" {
		t.Fatalf("sockets=%+v inodes=%v", sockets, inodes)
	}
	enrichSocketsFromProc(context.Background(), sockets, inodes, root)
	if sockets[0].Process != "tailscaled" || sockets[0].PID != 4321 || sockets[0].Port != 41641 {
		t.Fatalf("enriched socket = %+v, want tailscaled/4321 on 41641", sockets[0])
	}
}

func TestEnrichSocketsFromProcNumericOrderAndCanceledContext(t *testing.T) {
	root := t.TempDir()
	for _, pid := range []string{"10", "2"} {
		pidDir := filepath.Join(root, pid)
		if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		comm := "proc" + pid
		if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:[98765]", filepath.Join(pidDir, "fd", "10")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:[98765]", filepath.Join(pidDir, "fd", "2")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:[54321]", filepath.Join(pidDir, "fd", "3")); err != nil {
			t.Fatal(err)
		}
	}

	sockets := []models.ListeningSocket{{Protocol: "udp"}, {Protocol: "udp"}}
	inodes := []string{"98765", "54321"}
	enrichSocketsFromProc(context.Background(), sockets, inodes, root)
	if sockets[0].Process != "proc2" || sockets[0].PID != 2 {
		t.Errorf("socket 0 = %+v, want lowest numeric PID 2", sockets[0])
	}
	if sockets[1].Process != "proc2" || sockets[1].PID != 2 {
		t.Errorf("socket 1 = %+v, want proc2/2 via numeric fd lookup", sockets[1])
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	canceled := []models.ListeningSocket{{Protocol: "udp"}}
	enrichSocketsFromProc(ctx, canceled, []string{"98765"}, root)
	if canceled[0].Process != "" || canceled[0].PID != 0 {
		t.Errorf("canceled enrich = %+v, want unchanged", canceled[0])
	}
}

func TestParseSSOutputPreservesDistinctOwnersSameBinding(t *testing.T) {
	tailscaled := `udp   UNCONN 0      0      0.0.0.0:41641       0.0.0.0:*    users:(("tailscaled",pid=100,fd=3))`
	nc := `udp   UNCONN 0      0      0.0.0.0:41641       0.0.0.0:*    users:(("nc",pid=200,fd=4))`
	for _, lines := range [][]string{{tailscaled, nc}, {nc, tailscaled}} {
		got := ParseSSOutput(strings.Join(lines, "\n"))
		if len(got) != 2 {
			t.Fatalf("got %d sockets, want 2: %+v", len(got), got)
		}
		owners := map[string]int{}
		for _, socket := range got {
			owners[socket.Process] = socket.PID
		}
		if owners["tailscaled"] != 100 || owners["nc"] != 200 {
			t.Fatalf("owners = %v, want tailscaled=100 and nc=200", owners)
		}
	}
}

func TestProcNetEnrichDedupePreservesDistinctOwnersSameBinding(t *testing.T) {
	root := t.TempDir()
	for _, tc := range []struct {
		pid   int
		comm  string
		fd    string
		inode string
	}{
		{100, "tailscaled", "3", "11111"},
		{200, "nc", "4", "22222"},
	} {
		dir := filepath.Join(root, fmt.Sprintf("%d", tc.pid))
		if err := os.MkdirAll(filepath.Join(dir, "fd"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "comm"), []byte(tc.comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("socket:["+tc.inode+"]", filepath.Join(dir, "fd", tc.fd)); err != nil {
			t.Fatal(err)
		}
	}

	row := func(inode string) string {
		return "   0: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 2\n"
	}
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	for _, lines := range [][]string{{row("11111"), row("22222")}, {row("22222"), row("11111")}} {
		sockets, inodes := parseProcNetWithInodes(header+strings.Join(lines, ""), "udp", false)
		enrichSocketsFromProc(context.Background(), sockets, inodes, root)
		got := dedupeSockets(sockets)
		if len(got) != 2 {
			t.Fatalf("got %d sockets, want 2: %+v", len(got), got)
		}
		owners := map[string]int{}
		for _, socket := range got {
			owners[socket.Process] = socket.PID
		}
		if owners["tailscaled"] != 100 || owners["nc"] != 200 {
			t.Fatalf("owners = %v, want tailscaled=100 and nc=200", owners)
		}
	}
}

func TestProcNetEnrichDedupePreservesUnresolvedSibling(t *testing.T) {
	root := t.TempDir()
	for pid := 1; pid <= 520; pid++ {
		if err := os.MkdirAll(filepath.Join(root, fmt.Sprintf("%d", pid)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	daemonDir := filepath.Join(root, "9000")
	if err := os.MkdirAll(filepath.Join(daemonDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daemonDir, "comm"), []byte("tailscaled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[11111]", filepath.Join(daemonDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}
	ncDir := filepath.Join(root, "9001")
	if err := os.MkdirAll(filepath.Join(ncDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ncDir, "comm"), []byte("nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[98765]", filepath.Join(ncDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}

	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	row := func(inode string) string {
		return "   0: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 2\n"
	}
	for _, lines := range [][]string{{row("11111"), row("98765")}, {row("98765"), row("11111")}} {
		sockets, inodes := parseProcNetWithInodes(header+strings.Join(lines, ""), "udp", false)
		enrichSocketsFromProc(context.Background(), sockets, inodes, root)
		got := dedupeSocketsWithInodes(sockets, inodes)
		if len(got) != 2 {
			t.Fatalf("got %d sockets, want 2: %+v", len(got), got)
		}
		owners := map[string]int{}
		for _, socket := range got {
			owners[socket.Process] = socket.PID
		}
		if owners["tailscaled"] != 9000 || owners[""] != 0 {
			t.Fatalf("owners = %v, want tailscaled=9000 and unresolved", owners)
		}
	}
}

func TestProcNetDedupePreservesUnresolvedSiblingsAbsentMatchingInodes(t *testing.T) {
	root := t.TempDir()
	pidDir := filepath.Join(root, "4321")
	if err := os.MkdirAll(filepath.Join(pidDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("tailscaled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[11111]", filepath.Join(pidDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}

	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	row := func(inode string) string {
		return "   0: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 " + inode + " 2\n"
	}
	cases := [][]string{
		{row("11111"), row("22222"), row("0")},
		{row("0"), row("22222"), row("11111")},
		{row("11111"), row("0"), row("0")},
		{row("0"), row("0"), row("11111")},
	}
	for _, rows := range cases {
		sockets, inodes := parseProcNetWithInodes(header+strings.Join(rows, ""), "udp", false)
		enrichSocketsFromProc(context.Background(), sockets, inodes, root)
		got := dedupeSocketsWithInodes(sockets, inodes)
		if len(got) != 3 {
			t.Fatalf("rows=%v got %d sockets, want 3: %+v", rows, len(got), got)
		}
		attributed := 0
		for _, socket := range got {
			if socket.Process == "tailscaled" && socket.PID == 4321 {
				attributed++
			}
		}
		if attributed != 1 {
			t.Fatalf("rows=%v attributed = %d, want 1: %+v", rows, attributed, got)
		}
	}
}

func TestParseSSOutputPreservesAttributedAndUnresolvedSibling(t *testing.T) {
	tailscaled := `udp   UNCONN 0      0      0.0.0.0:41641       0.0.0.0:*    users:(("tailscaled",pid=100,fd=3))`
	unresolved := `udp   UNCONN 0      0      0.0.0.0:41641       0.0.0.0:*`
	for _, lines := range [][]string{{tailscaled, unresolved}, {unresolved, tailscaled}} {
		got := ParseSSOutput(strings.Join(lines, "\n"))
		if len(got) != 2 {
			t.Fatalf("got %d sockets, want 2: %+v", len(got), got)
		}
		owners := map[string]int{}
		for _, socket := range got {
			owners[socket.Process] = socket.PID
		}
		if owners["tailscaled"] != 100 || owners[""] != 0 {
			t.Fatalf("owners = %v, want tailscaled=100 and unresolved", owners)
		}
	}
}

func TestDedupeSocketsDistinctPIDsAfterNoPIDUpgrade(t *testing.T) {
	sockets := []models.ListeningSocket{
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "app", PID: 0, Public: true},
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "app", PID: 100, Public: true},
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Process: "app", PID: 200, Public: true},
	}
	got := dedupeSockets(sockets)
	if len(got) != 2 {
		t.Fatalf("got %d sockets, want 2 distinct PIDs (100 and 200): %+v", len(got), got)
	}
	pids := map[int]bool{got[0].PID: true, got[1].PID: true}
	if !pids[100] || !pids[200] {
		t.Fatalf("pids = %v, want 100 and 200", pids)
	}
}

func TestEnrichSocketsFromProcFindsLowNumericFDUnderCap(t *testing.T) {
	root := t.TempDir()
	pidDir := filepath.Join(root, "4321")
	fdDir := filepath.Join(pidDir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("tailscaled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[98765]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}
	for fd := 1000; fd < 1300; fd++ {
		if err := os.WriteFile(filepath.Join(fdDir, fmt.Sprintf("%d", fd)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	udp := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:A2A9 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 98765 2
`
	sockets, inodes := parseProcNetWithInodes(udp, "udp", false)
	enrichSocketsFromProc(context.Background(), sockets, inodes, root)
	if sockets[0].Process != "tailscaled" || sockets[0].PID != 4321 {
		t.Fatalf("enriched socket = %+v, want tailscaled/4321", sockets[0])
	}
}

func TestCorrelateSocketsWithProcessesPreservesExistingAttribution(t *testing.T) {
	procs := []models.ProcessInfo{{PID: 200, Comm: "tailscaled"}}
	services := []models.ServiceInfo{{Unit: "tailscaled.service", PID: 999}}
	sockets := []models.ListeningSocket{
		{Protocol: "udp", Port: 41641, PID: 999},
		{Protocol: "udp", Port: 41641, ContainerID: "abc", ContainerName: "tailscale"},
	}
	got := CorrelateSocketsWithProcesses(sockets, procs, services)
	if got[0].Process != "" || got[0].PID != 999 {
		t.Errorf("existing PID overwritten: %+v", got[0])
	}
	if got[1].Process != "" || got[1].PID != 0 || got[1].ContainerID != "abc" || got[1].ContainerName != "tailscale" {
		t.Errorf("docker attribution overwritten: %+v", got[1])
	}
}

func TestCorrelateSocketsWithProcesses(t *testing.T) {
	procs := []models.ProcessInfo{
		{PID: 300, Comm: "tailscaled"},
		{PID: 200, Comm: "tailscaled"},
		{PID: 400, Comm: "wireguard-go"},
		{PID: 401, Comm: "boringtun"},
	}
	services := []models.ServiceInfo{{Unit: "tailscaled.service", PID: 999}}

	sockets := []models.ListeningSocket{
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 41641, Public: true},
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 51820, Public: true},
	}
	got := CorrelateSocketsWithProcesses(sockets, procs, services)
	if s := findSocket(t, got, "udp", "0.0.0.0", 41641); s.Process != "" || s.PID != 0 {
		t.Errorf("41641 blindly attributed = %+v, want unattributed", s)
	}
	if s := findSocket(t, got, "udp", "0.0.0.0", 51820); s.Process != "" || s.PID != 0 {
		t.Errorf("51820 blindly attributed = %+v, want unattributed", s)
	}

	serviceOnly := CorrelateSocketsWithProcesses(
		[]models.ListeningSocket{{Protocol: "udp", Port: 41641}},
		nil,
		services,
	)
	if serviceOnly[0].Process != "" || serviceOnly[0].PID != 0 {
		t.Errorf("service-only attribution = %+v, want unattributed", serviceOnly[0])
	}
}

func TestEnrichSocketsFromProcFindsDaemonBeyond512PIDs(t *testing.T) {
	root := t.TempDir()
	for pid := 1; pid <= 520; pid++ {
		if err := os.MkdirAll(filepath.Join(root, fmt.Sprintf("%d", pid)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	pidDir := filepath.Join(root, "9000")
	fdDir := filepath.Join(pidDir, "fd")
	if err := os.MkdirAll(fdDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte("tailscaled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[98765]", filepath.Join(fdDir, "3")); err != nil {
		t.Fatal(err)
	}

	sockets := []models.ListeningSocket{{Protocol: "udp", Port: 41641}}
	enrichSocketsFromProc(context.Background(), sockets, []string{"98765"}, root)
	if sockets[0].Process != "tailscaled" || sockets[0].PID != 9000 {
		t.Fatalf("enriched socket = %+v, want tailscaled/9000", sockets[0])
	}
}

func TestEnrichSocketsFromProcDoesNotMisattributeSiblingListener(t *testing.T) {
	root := t.TempDir()
	for pid := 1; pid <= 520; pid++ {
		if err := os.MkdirAll(filepath.Join(root, fmt.Sprintf("%d", pid)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	daemonDir := filepath.Join(root, "9000")
	if err := os.MkdirAll(filepath.Join(daemonDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(daemonDir, "comm"), []byte("tailscaled\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[11111]", filepath.Join(daemonDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}
	ncDir := filepath.Join(root, "9001")
	if err := os.MkdirAll(filepath.Join(ncDir, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ncDir, "comm"), []byte("nc\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[98765]", filepath.Join(ncDir, "fd", "3")); err != nil {
		t.Fatal(err)
	}

	sockets := []models.ListeningSocket{{Protocol: "udp", Port: 41641}}
	enrichSocketsFromProc(context.Background(), sockets, []string{"98765"}, root)
	if sockets[0].Process != "" || sockets[0].PID != 0 {
		t.Fatalf("misattributed socket = %+v, want unattributed", sockets[0])
	}
}

func TestCorrelateSocketsWithDocker(t *testing.T) {
	sockets := []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 22, Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9000, Process: "hostnet-app", Public: true},
		{Protocol: "udp", BindAddress: "0.0.0.0", Port: 5353, Public: true},
	}
	docker := models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{
			{
				ID:    "abc123def456",
				Name:  "web",
				State: "running",
				Ports: []models.DockerPortBinding{
					{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"},
				},
			},
			{
				ID:          "def456abc123",
				Name:        "hostnet-app",
				State:       "running",
				HostNetwork: true,
			},
			{
				ID:    "999999999999",
				Name:  "stopped",
				State: "exited",
				Ports: []models.DockerPortBinding{
					{HostIP: "0.0.0.0", HostPort: 22, ContainerPort: 22, Protocol: "tcp"},
				},
			},
		},
	}

	result := CorrelateSocketsWithDocker(sockets, docker)

	if s := findSocket(t, result, "tcp", "0.0.0.0", 8080); s.ContainerID != "abc123def456" || s.ContainerName != "web" {
		t.Errorf("8080 container = %q/%q, want abc123def456/web", s.ContainerID, s.ContainerName)
	}
	if s := findSocket(t, result, "tcp", "0.0.0.0", 22); s.ContainerID != "" {
		t.Errorf("22 should not match an exited container, got %q", s.ContainerID)
	}
	if s := findSocket(t, result, "tcp", "0.0.0.0", 9000); s.ContainerID != "def456abc123" {
		t.Errorf("9000 container = %q, want def456abc123", s.ContainerID)
	}
	if s := findSocket(t, result, "udp", "0.0.0.0", 5353); s.ContainerID != "" {
		t.Errorf("udp 5353 should not match, got %q", s.ContainerID)
	}
}

func TestCorrelateSocketsWithDockerBindAddress(t *testing.T) {
	sockets := []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Public: true},
		{Protocol: "tcp", BindAddress: "127.0.0.1", Port: 8081},
		{Protocol: "tcp", BindAddress: "::", Port: 8443, Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9000, Public: true},
	}
	docker := models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{
			{
				ID:    "aaa111",
				Name:  "loopback-only",
				State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
			},
			{
				ID:    "bbb222",
				Name:  "loopback-match",
				State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "127.0.0.1", HostPort: 8081, ContainerPort: 80, Protocol: "tcp"}},
			},
			{
				ID:    "ccc333",
				Name:  "ipv6-wildcard",
				State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "::", HostPort: 8443, ContainerPort: 443, Protocol: "tcp"}},
			},
			{
				ID:    "ddd444",
				Name:  "all-interfaces",
				State: "running",
				Ports: []models.DockerPortBinding{{HostIP: "", HostPort: 9000, ContainerPort: 9000, Protocol: "tcp"}},
			},
		},
	}

	result := CorrelateSocketsWithDocker(sockets, docker)

	if s := findSocket(t, result, "tcp", "0.0.0.0", 8080); s.ContainerID != "" {
		t.Errorf("0.0.0.0:8080 matched loopback-only container %q", s.ContainerID)
	}
	if s := findSocket(t, result, "tcp", "127.0.0.1", 8081); s.ContainerID != "bbb222" {
		t.Errorf("127.0.0.1:8081 container = %q, want bbb222", s.ContainerID)
	}
	if s := findSocket(t, result, "tcp", "::", 8443); s.ContainerID != "ccc333" {
		t.Errorf(":::8443 container = %q, want ccc333", s.ContainerID)
	}
	if s := findSocket(t, result, "tcp", "0.0.0.0", 9000); s.ContainerID != "ddd444" {
		t.Errorf("0.0.0.0:9000 container = %q, want ddd444", s.ContainerID)
	}
}

func TestCorrelateSocketsWithDockerHostNetworkName(t *testing.T) {
	sockets := []models.ListeningSocket{
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9100, Process: "nginx", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9200, Process: "web", Public: true},
		{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9300, Process: "postgres", Public: true},
	}
	docker := models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{
			{ID: "host1", Name: "my-nginx-server", State: "running", HostNetwork: true},
			{ID: "host2", Name: "hostnet-app", State: "running", HostNetwork: true},
			{ID: "host3", Name: "webapp", State: "running", HostNetwork: true},
		},
	}

	result := CorrelateSocketsWithDocker(sockets, docker)

	if s := findSocket(t, result, "tcp", "0.0.0.0", 9100); s.ContainerID != "host1" {
		t.Errorf("token match container = %q, want host1", s.ContainerID)
	}
	if s := findSocket(t, result, "tcp", "0.0.0.0", 9200); s.ContainerID != "" {
		t.Errorf("webapp should not match bare token web, got %q", s.ContainerID)
	}
	if s := findSocket(t, result, "tcp", "0.0.0.0", 9300); s.ContainerID != "" {
		t.Errorf("postgres should not match, got %q", s.ContainerID)
	}
}

func TestParseUFWStatus(t *testing.T) {
	active := `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
80,443/tcp                 ALLOW IN    Anywhere
5432/tcp                   DENY IN     10.0.0.0/8
8080/tcp                   LIMIT IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`
	firewall := ParseUFWStatus(active)
	if !firewall.Active {
		t.Error("firewall should be active")
	}
	if firewall.Backend != "ufw" {
		t.Errorf("backend = %q, want ufw", firewall.Backend)
	}
	if firewall.DefaultInbound != "deny" || firewall.DefaultOutbound != "allow" {
		t.Errorf("defaults = %q/%q, want deny/allow", firewall.DefaultInbound, firewall.DefaultOutbound)
	}
	if len(firewall.Rules) != 5 {
		t.Fatalf("got %d rules, want 5: %+v", len(firewall.Rules), firewall.Rules)
	}

	sshRule := findRule(t, firewall.Rules, "22")
	if sshRule.Action != "ALLOW" || sshRule.Protocol != "tcp" || sshRule.From != "Anywhere" || sshRule.Direction != "in" {
		t.Errorf("unexpected ssh rule: %+v", sshRule)
	}

	dbRule := findRule(t, firewall.Rules, "5432")
	if dbRule.Action != "DENY" || dbRule.From != "10.0.0.0/8" {
		t.Errorf("unexpected db rule: %+v", dbRule)
	}

	inactive := ParseUFWStatus("Status: inactive\n")
	if inactive.Active {
		t.Error("firewall should be inactive")
	}
	if inactive.DefaultInbound != "unknown" {
		t.Errorf("default inbound = %q, want unknown", inactive.DefaultInbound)
	}
	if inactive.Rules == nil {
		t.Error("inactive rules should be non-nil")
	}

	tailscaleScoped := ParseUFWStatus(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp on tailscale0       ALLOW IN    Anywhere
41641/udp                  ALLOW IN    Anywhere
22/tcp (v6) on tailscale0  ALLOW IN    Anywhere (v6)
`)
	if len(tailscaleScoped.Rules) != 3 {
		t.Fatalf("tailscale rules len = %d, want 3", len(tailscaleScoped.Rules))
	}
	if tailscaleScoped.Rules[0].From != "on tailscale0" {
		t.Errorf("ssh rule From = %q, want %q", tailscaleScoped.Rules[0].From, "on tailscale0")
	}
	if tailscaleScoped.Rules[1].From != "Anywhere" {
		t.Errorf("udp rule From = %q, want Anywhere", tailscaleScoped.Rules[1].From)
	}
	if tailscaleScoped.Rules[2].From != "on tailscale0" {
		t.Errorf("ssh v6 rule From = %q, want %q", tailscaleScoped.Rules[2].From, "on tailscale0")
	}
}

func TestParseUFWStatusApplicationProfiles(t *testing.T) {
	output := `Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
OpenSSH                    ALLOW IN    Anywhere
Nginx Full                 ALLOW IN    Anywhere
Apache Secure              ALLOW IN    Anywhere
CUPS                       LIMIT IN    Anywhere
OpenSSH (v6)               ALLOW IN    Anywhere (v6)
`
	firewall := ParseUFWStatus(output)
	if len(firewall.Rules) != 6 {
		t.Fatalf("got %d rules, want 6: %+v", len(firewall.Rules), firewall.Rules)
	}
	if rule := findRule(t, firewall.Rules, "22"); rule.Protocol != "tcp" || rule.Action != "ALLOW" {
		t.Errorf("OpenSSH rule = %+v, want ALLOW 22/tcp", rule)
	}
	if rule := findRule(t, firewall.Rules, "80"); rule.Protocol != "tcp" || rule.Action != "ALLOW" {
		t.Errorf("Nginx Full port 80 rule = %+v", rule)
	}
	if rule := findRule(t, firewall.Rules, "443"); rule.Protocol != "tcp" || rule.Action != "ALLOW" {
		t.Errorf("Nginx Full port 443 rule = %+v", rule)
	}
	if rule := findRule(t, firewall.Rules, "631"); rule.Action != "LIMIT" {
		t.Errorf("CUPS rule = %+v, want LIMIT 631/tcp", rule)
	}
	for _, rule := range firewall.Rules {
		if rule.Port == "OpenSSH" || rule.Port == "Nginx" {
			t.Errorf("profile name leaked into port: %+v", rule)
		}
	}
}

func TestParseNftRuleset(t *testing.T) {
	output := `table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif "lo" accept
		tcp dport 22 accept
		tcp dport { 80, 443 } accept
		udp dport 53 accept
		ip saddr 10.0.0.0/8 tcp dport 5432 accept
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
	}
	chain output {
		type filter hook output priority filter; policy accept;
	}
}
`
	firewall := ParseNftRuleset(output)
	if firewall.Backend != "nftables" || !firewall.Active {
		t.Errorf("backend/active = %q/%v", firewall.Backend, firewall.Active)
	}
	if firewall.DefaultInbound != "deny" {
		t.Errorf("default inbound = %q, want deny", firewall.DefaultInbound)
	}
	if len(firewall.Rules) != 5 {
		t.Fatalf("got %d rules, want 5: %+v", len(firewall.Rules), firewall.Rules)
	}

	if rule := findRule(t, firewall.Rules, "22"); rule.Protocol != "tcp" || rule.Action != "ACCEPT" {
		t.Errorf("unexpected 22 rule: %+v", rule)
	}
	if rule := findRule(t, firewall.Rules, "443"); rule.Protocol != "tcp" {
		t.Errorf("unexpected 443 rule: %+v", rule)
	}
	if rule := findRule(t, firewall.Rules, "53"); rule.Protocol != "udp" {
		t.Errorf("unexpected 53 rule: %+v", rule)
	}
	if rule := findRule(t, firewall.Rules, "5432"); rule.From != "10.0.0.0/8" {
		t.Errorf("unexpected 5432 rule: %+v", rule)
	}
}

func TestParseIPTablesSave(t *testing.T) {
	output := `-P INPUT DROP
-P FORWARD DROP
-P OUTPUT ACCEPT
-N DOCKER
-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 5432 -j ACCEPT
-A INPUT -p udp -m udp --dport 53 -j ACCEPT
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -j DROP
-A OUTPUT -p tcp -m tcp --dport 443 -j ACCEPT
`
	firewall := ParseIPTablesSave(output)
	if firewall.Backend != "iptables" || !firewall.Active {
		t.Errorf("backend/active = %q/%v", firewall.Backend, firewall.Active)
	}
	if firewall.DefaultInbound != "deny" || firewall.DefaultOutbound != "allow" {
		t.Errorf("defaults = %q/%q, want deny/allow", firewall.DefaultInbound, firewall.DefaultOutbound)
	}
	if len(firewall.Rules) != 6 {
		t.Fatalf("got %d rules, want 6: %+v", len(firewall.Rules), firewall.Rules)
	}
	if rule := findRule(t, firewall.Rules, "5432"); rule.From != "10.0.0.0/8" || rule.Protocol != "tcp" {
		t.Errorf("unexpected 5432 rule: %+v", rule)
	}
	if rule := findRule(t, firewall.Rules, "443"); rule.Action != "ACCEPT" {
		t.Errorf("unexpected 443 rule: %+v", rule)
	}
	if rule := firewall.Rules[5]; rule.Action != "DROP" || rule.Port != "any" || rule.Protocol != "any" || rule.From != "Anywhere" {
		t.Errorf("unexpected catch-all rule: %+v", rule)
	}
}

func TestParseSSHConfig(t *testing.T) {
	main := `/etc/ssh/sshd_config`
	dropIn := `/etc/ssh/sshd_config.d/50-cloud-init.conf`
	files := map[string]string{
		main: `# Ubuntu default
Include /etc/ssh/sshd_config.d/*.conf
Port 22
PermitRootLogin yes
PasswordAuthentication yes
MaxAuthTries 6
X11Forwarding yes

Match User anoncvs
    X11Forwarding no
    AllowTcpForwarding no
`,
		dropIn: `PasswordAuthentication no
PermitRootLogin no
MaxAuthTries 3
`,
	}

	config := ParseSSHConfig(files, []string{main, dropIn})
	if !config.Present {
		t.Error("config should be present")
	}
	if config.PasswordAuthentication != "no" {
		t.Errorf("PasswordAuthentication = %q, want no (drop-in wins)", config.PasswordAuthentication)
	}
	if config.PermitRootLogin != "no" {
		t.Errorf("PermitRootLogin = %q, want no", config.PermitRootLogin)
	}
	if config.MaxAuthTries != 3 {
		t.Errorf("MaxAuthTries = %d, want 3", config.MaxAuthTries)
	}
	if config.Port != 22 {
		t.Errorf("Port = %d, want 22", config.Port)
	}
	if config.X11Forwarding != "yes" {
		t.Errorf("X11Forwarding = %q, want yes (Match block ignored)", config.X11Forwarding)
	}
	if config.PubkeyAuthentication != "yes" || config.PermitEmptyPasswords != "no" {
		t.Errorf("defaults not applied: %+v", config)
	}
	if len(config.ConfigFiles) != 2 {
		t.Errorf("ConfigFiles = %v, want 2 files", config.ConfigFiles)
	}

	defaults := ParseSSHConfig(map[string]string{}, nil)
	if defaults.Present {
		t.Error("empty config should not be present")
	}
	if defaults.Port != 22 || defaults.PermitRootLogin != "prohibit-password" ||
		defaults.PasswordAuthentication != "yes" || defaults.PubkeyAuthentication != "yes" ||
		defaults.PermitEmptyPasswords != "no" || defaults.MaxAuthTries != 6 || defaults.X11Forwarding != "no" {
		t.Errorf("unexpected defaults: %+v", defaults)
	}
}

func TestParseSSHConfigMatchOnly(t *testing.T) {
	main := `/etc/ssh/sshd_config`
	files := map[string]string{
		main: `Port 2222
Match User backup
    Port 2022
`,
	}
	config := ParseSSHConfig(files, []string{main})
	if config.Port != 2222 {
		t.Errorf("Port = %d, want 2222", config.Port)
	}
}

func TestParseSSHConfigIgnoresDropInsWithoutInclude(t *testing.T) {
	main := `/etc/ssh/sshd_config`
	dropIn := `/etc/ssh/sshd_config.d/50-cloud-init.conf`
	files := map[string]string{
		main: `Port 22
PasswordAuthentication yes
`,
		dropIn: `PasswordAuthentication no
Port 2222
PermitRootLogin no
`,
	}

	config := ParseSSHConfig(files, []string{main, dropIn})
	if config.PasswordAuthentication != "yes" {
		t.Errorf("PasswordAuthentication = %q, want yes (drop-in ignored)", config.PasswordAuthentication)
	}
	if config.Port != 22 {
		t.Errorf("Port = %d, want 22 (drop-in ignored)", config.Port)
	}
	if config.PermitRootLogin != "prohibit-password" {
		t.Errorf("PermitRootLogin = %q, want default (drop-in ignored)", config.PermitRootLogin)
	}
	if len(config.ConfigFiles) != 1 || config.ConfigFiles[0] != main {
		t.Errorf("ConfigFiles = %v, want only %s", config.ConfigFiles, main)
	}

	unmatched := map[string]string{
		main:   "Include /etc/ssh/other.d/*.conf\nPort 22\n",
		dropIn: "Port 2222\n",
	}
	if config := ParseSSHConfig(unmatched, []string{main, dropIn}); config.Port != 22 {
		t.Errorf("Port = %d, want 22 (non-matching Include)", config.Port)
	}
}

func TestParseDockerInspectJSON(t *testing.T) {
	raw := []byte(`[
  {
    "Id": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
    "Name": "/web",
    "Image": "sha256:deadbeef",
    "State": {"Status": "running", "Running": true},
    "Config": {"Image": "nginx:latest", "User": "root"},
    "HostConfig": {
      "Privileged": true,
      "NetworkMode": "host",
      "PidMode": "host",
      "IpcMode": "host",
      "Binds": ["/var/run/docker.sock:/var/run/docker.sock"]
    },
    "Mounts": [
      {"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock"},
      {"Source": "/data", "Destination": "/usr/share/nginx/html"}
    ],
    "NetworkSettings": {
      "Ports": {
        "80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}],
        "443/tcp": [{"HostIp": "::", "HostPort": "8443"}]
      }
    }
  },
  {
    "Id": "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
    "Name": "/db",
    "State": {"Status": "running", "Running": true},
    "Config": {"Image": "postgres:16", "User": "postgres"},
    "HostConfig": {"NetworkMode": "bridge"},
    "NetworkSettings": {
      "Ports": {
        "5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "5432"}]
      }
    }
  }
]`)

	containers, err := ParseDockerInspectJSON(raw)
	if err != nil {
		t.Fatalf("ParseDockerInspectJSON: %v", err)
	}
	if len(containers) != 2 {
		t.Fatalf("got %d containers, want 2", len(containers))
	}

	web := containers[0]
	if web.ID != "abcdef012345" {
		t.Errorf("ID = %q, want 12-char short id", web.ID)
	}
	if web.Name != "web" {
		t.Errorf("Name = %q, want web", web.Name)
	}
	if web.Image != "nginx:latest" {
		t.Errorf("Image = %q, want nginx:latest", web.Image)
	}
	if web.State != "running" {
		t.Errorf("State = %q, want running", web.State)
	}
	if web.User != "root" || !web.RunningAsRoot {
		t.Errorf("user = %q root = %v, want root/true", web.User, web.RunningAsRoot)
	}
	if !web.Privileged || !web.DockerSock || !web.HostNetwork || !web.HostPID || !web.HostIPC {
		t.Errorf("unexpected flags: %+v", web)
	}
	if len(web.Mounts) != 2 {
		t.Errorf("Mounts = %v, want 2", web.Mounts)
	}
	if len(web.Ports) != 2 {
		t.Fatalf("Ports = %+v, want 2", web.Ports)
	}
	webPort := findDockerPort(t, web.Ports, 8080)
	if webPort.ContainerPort != 80 || webPort.Protocol != "tcp" || webPort.HostIP != "0.0.0.0" {
		t.Errorf("unexpected 8080 binding: %+v", webPort)
	}
	if p := findDockerPort(t, web.Ports, 8443); p.ContainerPort != 443 || p.Protocol != "tcp" {
		t.Errorf("unexpected 8443 binding: %+v", p)
	}

	db := containers[1]
	if db.RunningAsRoot {
		t.Error("postgres container should not be root")
	}
	if db.DockerSock || db.Privileged || db.HostNetwork {
		t.Errorf("unexpected flags: %+v", db)
	}
	if p := findDockerPort(t, db.Ports, 5432); p.ContainerPort != 5432 || p.HostIP != "127.0.0.1" {
		t.Errorf("unexpected 5432 binding: %+v", p)
	}
}

func TestParseDockerInspectJSONSummaryShape(t *testing.T) {
	raw := []byte(`[
  {
    "Id": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
    "Names": ["/api"],
    "Image": "my/api:1",
    "State": "running",
    "Status": "Up 2 hours",
    "Ports": [
      {"IP": "0.0.0.0", "PrivatePort": 3000, "PublicPort": 3001, "Type": "tcp"}
    ],
    "HostConfig": {"NetworkMode": "bridge"}
  }
]`)

	containers, err := ParseDockerInspectJSON(raw)
	if err != nil {
		t.Fatalf("ParseDockerInspectJSON: %v", err)
	}
	if len(containers) != 1 {
		t.Fatalf("got %d containers, want 1", len(containers))
	}
	api := containers[0]
	if api.Name != "api" || api.Image != "my/api:1" || api.State != "running" {
		t.Errorf("unexpected summary container: %+v", api)
	}
	if !api.RunningAsRoot {
		t.Error("empty summary user should be treated as root")
	}
	if p := findDockerPort(t, api.Ports, 3001); p.ContainerPort != 3000 || p.Protocol != "tcp" {
		t.Errorf("unexpected port: %+v", p)
	}
}

func TestParseDpkgQuery(t *testing.T) {
	output := "bash\t5.2.15-2ubuntu1\tamd64\tinstall ok installed\n" +
		"curl\t8.5.0-2ubuntu10.1\tamd64\tinstall ok installed\n" +
		"old-lib\t1.0\tall\tdeinstall ok config-files\n"
	packages := ParseDpkgQuery(output)
	if len(packages) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(packages), packages)
	}
	if packages[0].Name != "bash" || packages[0].Version != "5.2.15-2ubuntu1" ||
		packages[0].Arch != "amd64" || packages[0].Ecosystem != "Ubuntu" || packages[0].Manager != "dpkg" {
		t.Errorf("unexpected package: %+v", packages[0])
	}
}

func TestParseApkList(t *testing.T) {
	output := "musl-1.2.4-r2\nca-certificates-20230506-r0\nnot a package\n"
	packages := ParseApkList(output)
	if len(packages) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(packages), packages)
	}
	if packages[1].Name != "ca-certificates" || packages[1].Version != "20230506-r0" {
		t.Errorf("unexpected apk package: %+v", packages[1])
	}
	if packages[0].Ecosystem != "Alpine" || packages[0].Manager != "apk" {
		t.Errorf("unexpected ecosystem: %+v", packages[0])
	}
}

func TestParseRpmQuery(t *testing.T) {
	output := "openssl\t3.0.7-24.el9\tx86_64\n"
	packages := ParseRpmQuery(output)
	if len(packages) != 1 {
		t.Fatalf("got %d packages, want 1", len(packages))
	}
	if packages[0].Name != "openssl" || packages[0].Version != "3.0.7-24.el9" ||
		packages[0].Arch != "x86_64" || packages[0].Ecosystem != "Red Hat" || packages[0].Manager != "rpm" {
		t.Errorf("unexpected rpm package: %+v", packages[0])
	}
}

func TestRefinePackageEcosystems(t *testing.T) {
	cases := []struct {
		distro  string
		version string
		want    string
	}{
		{"ubuntu", "24.04", "Ubuntu:24.04"},
		{"debian", "12", "Debian:12"},
		{"ubuntu", "", "Ubuntu"},
		{"alpine", "3.20.3", "Alpine:v3.20"},
		{"alpine", "", "Alpine"},
		{"rhel", "9.4", "Red Hat"},
		{"centos", "7", "Red Hat"},
		{"rocky", "9", "Red Hat"},
		{"almalinux", "9.3", "Red Hat"},
		{"", "", ""},
	}
	for _, tc := range cases {
		got := packageEcosystem(tc.distro, tc.version)
		if got != tc.want {
			t.Errorf("packageEcosystem(%q, %q) = %q, want %q", tc.distro, tc.version, got, tc.want)
		}
	}

	packages := []models.PackageInfo{
		{Name: "bash", Ecosystem: "Ubuntu", Manager: "dpkg"},
		{Name: "curl", Ecosystem: "Ubuntu", Manager: "dpkg"},
	}
	refined := refinePackageEcosystems(packages, "debian", "12")
	if refined[0].Ecosystem != "Debian:12" || refined[1].Ecosystem != "Debian:12" {
		t.Errorf("refined ecosystems = %q/%q, want Debian:12", refined[0].Ecosystem, refined[1].Ecosystem)
	}

	untouched := refinePackageEcosystems([]models.PackageInfo{{Name: "bash", Ecosystem: "Ubuntu"}}, "freebsd", "14")
	if untouched[0].Ecosystem != "Ubuntu" {
		t.Errorf("unknown distro ecosystem = %q, want parser default", untouched[0].Ecosystem)
	}
}

func TestParseCertPEM(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	fresh := newSelfSignedCert(t, now.Add(-time.Hour), now.Add(30*24*time.Hour), "example.test", "www.example.test")
	certs, err := ParseCertPEM(fresh, "/etc/ssl/certs/example.pem", now)
	if err != nil {
		t.Fatalf("ParseCertPEM: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("got %d certs, want 1", len(certs))
	}
	cert := certs[0]
	if cert.Source != "file" || cert.Target != "/etc/ssl/certs/example.pem" {
		t.Errorf("source/target = %q/%q", cert.Source, cert.Target)
	}
	if !strings.Contains(cert.Subject, "example.test") {
		t.Errorf("subject = %q", cert.Subject)
	}
	if cert.DaysRemaining != 30 {
		t.Errorf("DaysRemaining = %d, want 30", cert.DaysRemaining)
	}
	if !cert.SelfSigned || cert.Expired {
		t.Errorf("self_signed/expired = %v/%v, want true/false", cert.SelfSigned, cert.Expired)
	}
	if len(cert.SANs) != 2 {
		t.Errorf("SANs = %v, want 2", cert.SANs)
	}

	expiredPEM := newSelfSignedCert(t, now.Add(-48*time.Hour), now.Add(-24*time.Hour), "expired.test")
	expired, err := ParseCertPEM(expiredPEM, "expired.pem", now)
	if err != nil {
		t.Fatalf("ParseCertPEM expired: %v", err)
	}
	if !expired[0].Expired || expired[0].DaysRemaining > 0 {
		t.Errorf("expired cert: %+v", expired[0])
	}

	caPEM, leafPEM := newCertChain(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))
	chain, err := ParseCertPEM(append(caPEM, leafPEM...), "chain.pem", now)
	if err != nil {
		t.Fatalf("ParseCertPEM chain: %v", err)
	}
	if !strings.Contains(chain[0].Subject, "leaf.example.test") {
		t.Errorf("leaf selection picked %q", chain[0].Subject)
	}

	if _, err := ParseCertPEM([]byte("not a cert"), "bad.pem", now); err == nil {
		t.Error("expected error for invalid PEM")
	}
}

func TestParseCertPEMPublicKeyMetadata(t *testing.T) {
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa-2048: %v", err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa-256: %v", err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519: %v", err)
	}

	cases := []struct {
		name     string
		key      crypto.Signer
		wantAlgo string
		wantBits int
		wantSig  string
	}{
		{"rsa-2048", rsa2048, "RSA", 2048, "SHA256-RSA"},
		{"ecdsa-256", ecdsaKey, "ECDSA", 256, "ECDSA-SHA256"},
		{"ed25519", edKey, "Ed25519", 256, "Ed25519"},
	}
	if !fips140.Enforced() {
		rsa1024, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatalf("generate rsa-1024: %v", err)
		}
		cases = append(cases, struct {
			name     string
			key      crypto.Signer
			wantAlgo string
			wantBits int
			wantSig  string
		}{"rsa-1024", rsa1024, "RSA", 1024, "SHA256-RSA"})
	}
	for _, tc := range cases {
		pemBytes := newCertPEMWithKey(t, tc.key, now.Add(-time.Hour), now.Add(time.Hour))
		certs, err := ParseCertPEM(pemBytes, tc.name+".pem", now)
		if err != nil {
			t.Fatalf("%s: ParseCertPEM: %v", tc.name, err)
		}
		cert := certs[0]
		if cert.PublicKeyAlgo != tc.wantAlgo || cert.PublicKeyBits != tc.wantBits || cert.SignatureAlgo != tc.wantSig {
			t.Errorf("%s: got algo=%q bits=%d sig=%q, want algo=%q bits=%d sig=%q",
				tc.name, cert.PublicKeyAlgo, cert.PublicKeyBits, cert.SignatureAlgo,
				tc.wantAlgo, tc.wantBits, tc.wantSig)
		}
	}
}

func TestTLSDialAddress(t *testing.T) {
	cases := []struct {
		endpoint string
		want     string
	}{
		{"example.com", "example.com:443"},
		{"example.com:8443", "example.com:8443"},
		{"2001:db8::1", "[2001:db8::1]:443"},
		{"[2001:db8::1]", "[2001:db8::1]:443"},
		{"[2001:db8::1]:8443", "[2001:db8::1]:8443"},
		{"::1", "[::1]:443"},
	}
	for _, tc := range cases {
		if got := tlsDialAddress(tc.endpoint); got != tc.want {
			t.Errorf("tlsDialAddress(%q) = %q, want %q", tc.endpoint, got, tc.want)
		}
	}
}

func TestProbeTLSEndpoint(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer server.Close()

	endpoint := strings.TrimPrefix(server.URL, "https://")
	now := time.Now().UTC()
	info := ProbeTLSEndpoint(context.Background(), endpoint, now)
	if info.Error != "" {
		t.Fatalf("probe error: %s", info.Error)
	}
	if info.Source != "probe" || info.Target != endpoint {
		t.Errorf("source/target = %q/%q, want probe/%q", info.Source, info.Target, endpoint)
	}
	if info.Subject == "" || info.Issuer == "" {
		t.Errorf("missing subject/issuer: %+v", info)
	}
	if !info.NotAfter.After(now) {
		t.Errorf("NotAfter = %v, want after %v", info.NotAfter, now)
	}
}

func TestProbeTLSEndpointPQCMetadata(t *testing.T) {
	endpoint := startTLSProbeServer(t, netutil.ServerTLSConfig())

	info := ProbeTLSEndpoint(context.Background(), endpoint, time.Now().UTC())
	if info.Error != "" {
		t.Fatalf("probe error: %s", info.Error)
	}
	if info.TLSVersion != "TLS 1.3" {
		t.Errorf("TLSVersion = %q, want TLS 1.3", info.TLSVersion)
	}
	if info.CipherSuite == "" {
		t.Error("CipherSuite is empty")
	}
	if !info.PQCKeyExchange {
		t.Errorf("PQCKeyExchange = false, want true for %q", info.KeyExchange)
	}
	if !strings.Contains(strings.ToUpper(info.KeyExchange), "MLKEM") {
		t.Errorf("KeyExchange = %q, want an ML-KEM hybrid", info.KeyExchange)
	}
	if info.PublicKeyAlgo == "" || info.PublicKeyBits == 0 || info.SignatureAlgo == "" {
		t.Errorf("incomplete public key metadata: %+v", info)
	}
}

func TestProbeTLSEndpointClassicalKeyExchange(t *testing.T) {
	cfg := netutil.ServerTLSConfig()
	cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
	endpoint := startTLSProbeServer(t, cfg)

	info := ProbeTLSEndpoint(context.Background(), endpoint, time.Now().UTC())
	if info.Error != "" {
		t.Fatalf("probe error: %s", info.Error)
	}
	if info.PQCKeyExchange {
		t.Errorf("PQCKeyExchange = true, want false for %q", info.KeyExchange)
	}
	if info.KeyExchange != "P-256" {
		t.Errorf("KeyExchange = %q, want P-256", info.KeyExchange)
	}
}

func startTLSProbeServer(t *testing.T, cfg *tls.Config) string {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	server.TLS = cfg
	server.StartTLS()
	t.Cleanup(server.Close)
	return strings.TrimPrefix(server.URL, "https://")
}

func TestCollectAllNonNilSlices(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond})
	if facts.Host.IPs == nil {
		t.Error("Host.IPs is nil")
	}
	if facts.Ports == nil {
		t.Error("Ports is nil")
	}
	if facts.Firewall.Rules == nil {
		t.Error("Firewall.Rules is nil")
	}
	if facts.Docker.Containers == nil {
		t.Error("Docker.Containers is nil")
	}
	if facts.Packages == nil {
		t.Error("Packages is nil")
	}
	if facts.TLSCerts == nil {
		t.Error("TLSCerts is nil")
	}
	if facts.Processes == nil {
		t.Error("Processes is nil")
	}
	if facts.Services == nil {
		t.Error("Services is nil")
	}
	if facts.ContainerPackages == nil {
		t.Error("ContainerPackages is nil")
	}
	if facts.SnapshotMode != models.SnapshotModeFull {
		t.Errorf("SnapshotMode = %q, want %q", facts.SnapshotMode, models.SnapshotModeFull)
	}
	if len(facts.Collectors) != 13 {
		t.Errorf("got %d collector statuses, want 13", len(facts.Collectors))
	}
}

func TestCollectFastSkipsSlowCollectors(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	facts := CollectFast(ctx, Options{CommandTimeout: time.Millisecond})
	if facts.SnapshotMode != models.SnapshotModeFast {
		t.Errorf("SnapshotMode = %q, want %q", facts.SnapshotMode, models.SnapshotModeFast)
	}
	if facts.Packages == nil || facts.TLSCerts == nil || facts.ContainerPackages == nil {
		t.Error("fast-mode slices must be non-nil")
	}
	if len(facts.Packages) != 0 || len(facts.TLSCerts) != 0 || len(facts.ContainerPackages) != 0 {
		t.Errorf("fast mode collected slow facts: packages=%d tls=%d container=%d",
			len(facts.Packages), len(facts.TLSCerts), len(facts.ContainerPackages))
	}
	if len(facts.Collectors) != 9 {
		t.Fatalf("got %d collector statuses, want 9", len(facts.Collectors))
	}
	for _, status := range facts.Collectors {
		switch status.Name {
		case "packages", "tls", "container_packages":
			t.Errorf("fast mode ran slow collector %q", status.Name)
		}
	}
}

func TestCollectAllRecordsCollectorReports(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond})

	names := []string{
		"host", "ports", "firewall", "ssh", "docker", "processes", "services",
		"fim", "compliance", "packages", "tls", "container_packages", "stale_libraries",
	}
	if len(facts.CollectorReports) != len(names) {
		t.Fatalf("got %d collector reports, want %d", len(facts.CollectorReports), len(names))
	}
	if len(facts.Collectors) != len(names) {
		t.Fatalf("got %d collector statuses, want %d", len(facts.Collectors), len(names))
	}

	for _, name := range names {
		report, ok := facts.CollectorReports[name]
		if !ok {
			t.Fatalf("missing collector report for %q", name)
		}
		if report.Status == "" {
			t.Errorf("%s: empty report status", name)
		}
		if report.CollectedAt.IsZero() {
			t.Errorf("%s: missing collected_at", name)
		}
		if report.Authoritative && report.Status != models.CollectorStatusComplete {
			t.Errorf("%s: authoritative report with status %q", name, report.Status)
		}

		var status *models.CollectorStatus
		for i := range facts.Collectors {
			if facts.Collectors[i].Name == name {
				status = &facts.Collectors[i]
				break
			}
		}
		if status == nil {
			t.Fatalf("missing legacy collector status for %q", name)
		}
		wantOK := report.Authoritative || report.Status == models.CollectorStatusUnsupported || report.Status == models.CollectorStatusSkipped
		if status.OK != wantOK {
			t.Errorf("%s: legacy OK = %v, want %v (status=%q authoritative=%v)", name, status.OK, wantOK, report.Status, report.Authoritative)
		}
	}

	for _, name := range []string{"ports", "packages", "processes"} {
		if facts.CollectorReports[name].Authoritative {
			t.Errorf("%s: canceled collection must not be authoritative", name)
		}
	}
}

func TestCollectFastMarksSlowCollectorsSkipped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	facts := CollectFast(ctx, Options{CommandTimeout: time.Millisecond})
	if len(facts.Collectors) != 9 {
		t.Fatalf("got %d legacy collector statuses, want 9", len(facts.Collectors))
	}
	if len(facts.CollectorReports) != 13 {
		t.Fatalf("got %d collector reports, want 13", len(facts.CollectorReports))
	}

	for _, name := range []string{"packages", "tls", "container_packages", "stale_libraries"} {
		report, ok := facts.CollectorReports[name]
		if !ok {
			t.Fatalf("missing skipped report for %q", name)
		}
		if report.Status != models.CollectorStatusSkipped {
			t.Errorf("%s: status = %q, want %q", name, report.Status, models.CollectorStatusSkipped)
		}
		if report.Authoritative {
			t.Errorf("%s: skipped collector must not be authoritative", name)
		}
		for _, status := range facts.Collectors {
			if status.Name == name {
				t.Errorf("%s: skipped collector appended to legacy statuses", name)
			}
		}
	}
}

func TestCollectPackagesAndProcessesReportUnavailable(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	packages, err := CollectPackages(ctx)
	if got := statusOf(t, err); got != models.CollectorStatusUnavailable {
		t.Errorf("CollectPackages status = %q, want %q", got, models.CollectorStatusUnavailable)
	}
	if packages == nil {
		t.Error("CollectPackages returned a nil slice")
	}

	processes, err := CollectProcesses(ctx)
	if got := statusOf(t, err); got != models.CollectorStatusUnavailable {
		t.Errorf("CollectProcesses status = %q, want %q", got, models.CollectorStatusUnavailable)
	}
	if processes == nil {
		t.Error("CollectProcesses returned a nil slice")
	}
}

// statusOf extracts (and requires) an explicit collector status error.
func statusOf(t *testing.T, err error) string {
	t.Helper()
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) {
		t.Fatalf("error %v is not a collector status error", err)
	}
	return statusErr.status
}

func TestParseProcessList(t *testing.T) {
	output := `  PID  PPID USER     COMMAND         COMMAND
    1     0 root     systemd         /sbin/init splash
 1024     1 root     sshd            /usr/sbin/sshd -D
 2048  1024 www-data nginx           nginx: worker process
 4096     1 root     mysql           mysqld --user=mysql --password=hunter2
 5000     1 deploy   app             /usr/bin/app --token=abc123 --dsn postgres://user:s3cret@db/app
bad line
`
	processes := ParseProcessList(output)
	if len(processes) != 5 {
		t.Fatalf("got %d processes, want 5: %+v", len(processes), processes)
	}
	if processes[1].PID != 1024 || processes[1].PPID != 1 || processes[1].User != "root" ||
		processes[1].Comm != "sshd" || processes[1].Args != "/usr/sbin/sshd" {
		t.Errorf("unexpected sshd process: %+v", processes[1])
	}
	if processes[2].User != "www-data" || processes[2].Args != "nginx:" {
		t.Errorf("unexpected nginx process: %+v", processes[2])
	}
	if processes[3].Args != "mysqld" || processes[4].Args != "/usr/bin/app" {
		t.Errorf("default mode retained arguments: %+v", processes[3:])
	}
	for _, proc := range processes {
		for _, secret := range []string{"hunter2", "abc123", "s3cret", "postgres://user"} {
			if strings.Contains(proc.Args, secret) {
				t.Errorf("default mode leaked %q in %+v", secret, proc)
			}
		}
	}

	retained := ParseProcessListWithOptions(output, true)
	if len(retained) != 5 {
		t.Fatalf("got %d retained processes, want 5", len(retained))
	}
	if retained[1].Args != "/usr/sbin/sshd -D" {
		t.Errorf("retained sshd args = %q", retained[1].Args)
	}
	if retained[3].Args != "mysqld --user=mysql --password=[REDACTED]" {
		t.Errorf("retained mysql args = %q", retained[3].Args)
	}
	if !strings.Contains(retained[4].Args, "--token=[REDACTED]") || !strings.Contains(retained[4].Args, "--dsn [REDACTED]") {
		t.Errorf("retained app args not scrubbed: %q", retained[4].Args)
	}
	for _, proc := range retained {
		for _, secret := range []string{"hunter2", "abc123", "s3cret", "postgres://user"} {
			if strings.Contains(proc.Args, secret) {
				t.Errorf("retained mode leaked %q in %+v", secret, proc)
			}
		}
	}
}

func TestParseProcessListCaps(t *testing.T) {
	long := strings.Repeat("x", 600)
	processes := ParseProcessList(fmt.Sprintf("1 0 root long %s\n", long))
	if len(processes) != 1 {
		t.Fatalf("got %d processes, want 1", len(processes))
	}
	if len(processes[0].Args) != maxProcessArgs {
		t.Errorf("Args length = %d, want %d", len(processes[0].Args), maxProcessArgs)
	}

	retained := ParseProcessListWithOptions(fmt.Sprintf("1 0 root long %s\n", long), true)
	if len(retained) != 1 {
		t.Fatalf("got %d retained processes, want 1", len(retained))
	}
	if len(retained[0].Args) != maxProcessArgs {
		t.Errorf("retained Args length = %d, want %d", len(retained[0].Args), maxProcessArgs)
	}

	var many strings.Builder
	for i := 0; i < maxProcesses+5; i++ {
		fmt.Fprintf(&many, "%d 0 root proc%d proc%d\n", i+1, i, i)
	}
	if got := len(ParseProcessList(many.String())); got != maxProcesses {
		t.Errorf("got %d processes, want cap %d", got, maxProcesses)
	}
}

func TestParseSystemdServices(t *testing.T) {
	output := `  ssh.service                  loaded active running OpenBSD Secure Shell server
  nginx.service                loaded active running A high performance web server
  postgresql@16-main.service   loaded active running PostgreSQL Cluster 16-main
● broken.service               loaded failed failed  Broken unit
  tailscaled.socket            loaded active running Tailscale socket
0 loaded units listed.
`
	services := ParseSystemdServices(output)
	if len(services) != 4 {
		t.Fatalf("got %d services, want 4: %+v", len(services), services)
	}
	if services[0].Unit != "ssh.service" || services[0].ActiveState != "active" ||
		services[0].SubState != "running" || services[0].Description != "OpenBSD Secure Shell server" {
		t.Errorf("unexpected ssh service: %+v", services[0])
	}
	if services[2].Unit != "postgresql@16-main.service" {
		t.Errorf("template unit = %q", services[2].Unit)
	}
	if services[3].Unit != "broken.service" {
		t.Errorf("bullet-prefixed unit = %q", services[3].Unit)
	}
}

func TestCorrelateServicesWithProcesses(t *testing.T) {
	services := []models.ServiceInfo{
		{Unit: "ssh.service", ActiveState: "active", SubState: "running"},
		{Unit: "nginx.service", ActiveState: "active", SubState: "running"},
		{Unit: "postgresql@16-main.service", ActiveState: "active", SubState: "running"},
		{Unit: "redis-server.service", ActiveState: "active", SubState: "running"},
		{Unit: "missing.service", ActiveState: "active", SubState: "running"},
	}
	processes := []models.ProcessInfo{
		{PID: 100, User: "root", Comm: "sshd"},
		{PID: 200, User: "www-data", Comm: "nginx"},
		{PID: 250, User: "www-data", Comm: "nginx"},
		{PID: 300, User: "postgres", Comm: "postgres"},
		{PID: 400, User: "redis", Comm: "redis-server"},
	}

	correlated := CorrelateServicesWithProcesses(services, processes)
	if correlated[0].PID != 100 || correlated[0].Process != "sshd" || correlated[0].User != "root" {
		t.Errorf("ssh correlation = %+v", correlated[0])
	}
	if correlated[1].PID != 200 || correlated[1].Process != "nginx" || correlated[1].User != "www-data" {
		t.Errorf("nginx should match the lowest PID: %+v", correlated[1])
	}
	if correlated[2].PID != 300 || correlated[2].Process != "postgres" {
		t.Errorf("postgres correlation = %+v", correlated[2])
	}
	if correlated[3].PID != 400 || correlated[3].Process != "redis-server" {
		t.Errorf("redis correlation = %+v", correlated[3])
	}
	if correlated[4].PID != 0 || correlated[4].Process != "" {
		t.Errorf("missing service should stay unmatched: %+v", correlated[4])
	}
	if services[0].PID != 0 {
		t.Error("input services must not be mutated")
	}
}

func TestParseDpkgStatus(t *testing.T) {
	raw := `Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.15-2ubuntu1
Description: GNU Bourne Again SHell
 This is a continuation line.

Package: libc6
Status: install ok installed
Architecture: amd64
Version: 2.36-9+deb12u4

Package: removed
Status: deinstall ok config-files
Architecture: all
Version: 1.0
`
	ctr := models.DockerContainer{ID: "abc123", Name: "web", Image: "debian:12"}
	packages := ParseDpkgStatus(raw, ctr)
	if len(packages) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(packages), packages)
	}
	bash := packages[0]
	if bash.Name != "bash" || bash.Version != "5.2.15-2ubuntu1" || bash.Arch != "amd64" ||
		bash.Ecosystem != "Ubuntu" || bash.Manager != "dpkg" {
		t.Errorf("unexpected bash package: %+v", bash)
	}
	if bash.ContainerID != "abc123" || bash.ContainerName != "web" || bash.Image != "debian:12" {
		t.Errorf("missing container metadata: %+v", bash)
	}
	if packages[1].Ecosystem != "Debian" {
		t.Errorf("libc6 ecosystem = %q, want Debian", packages[1].Ecosystem)
	}
}

func TestParseApkInstalled(t *testing.T) {
	raw := `P:musl
V:1.2.4-r2
A:x86_64
T:the musl c library

P:busybox
V:1.36.1-r15
A:x86_64

`
	ctr := models.DockerContainer{ID: "def456", Name: "api", Image: "alpine:3.20"}
	packages := ParseApkInstalled(raw, ctr)
	if len(packages) != 2 {
		t.Fatalf("got %d packages, want 2: %+v", len(packages), packages)
	}
	busybox := packages[1]
	if busybox.Name != "busybox" || busybox.Version != "1.36.1-r15" || busybox.Arch != "x86_64" ||
		busybox.Ecosystem != "Alpine" || busybox.Manager != "apk" {
		t.Errorf("unexpected apk package: %+v", busybox)
	}
	if busybox.ContainerID != "def456" || busybox.ContainerName != "api" || busybox.Image != "alpine:3.20" {
		t.Errorf("missing container metadata: %+v", busybox)
	}
}

func TestCollectContainerPackagesReportsUnavailable(t *testing.T) {
	packages, err := CollectContainerPackages(context.Background(), models.DockerPosture{}, "")
	if got := statusOf(t, err); got != models.CollectorStatusUnavailable {
		t.Fatalf("status = %q, want %q", got, models.CollectorStatusUnavailable)
	}
	if packages == nil || len(packages) != 0 {
		t.Fatalf("packages = %+v, want empty non-nil slice", packages)
	}

	noRunning := models.DockerPosture{Available: true, Containers: []models.DockerContainer{
		{ID: "abc123", State: "exited"},
	}}
	packages, err = CollectContainerPackages(context.Background(), noRunning, "")
	if err != nil {
		t.Fatalf("CollectContainerPackages() error = %v", err)
	}
	if len(packages) != 0 {
		t.Fatalf("packages = %+v, want none for stopped containers", packages)
	}
}

func TestIsMissingPackageDBRejectsDaemonErrors(t *testing.T) {
	const dbPath = "/var/lib/dpkg/status"
	daemonErr := errors.New("docker exec cat /var/lib/dpkg/status: failed to connect to the docker API at unix:///tmp/missing.sock; dial unix /tmp/missing.sock: connect: no such file or directory: exit status 1")
	if isMissingPackageDB(daemonErr, dbPath) {
		t.Fatal("daemon socket connect error was misclassified as missing package DB")
	}
	permErr := errors.New("docker exec cat /var/lib/dpkg/status: permission denied while trying to connect to the Docker daemon socket: exit status 1")
	if isMissingPackageDB(permErr, dbPath) {
		t.Fatal("daemon permission error was misclassified as missing package DB")
	}
	catErr := errors.New("docker exec cat /var/lib/dpkg/status: cat: /var/lib/dpkg/status: No such file or directory: exit status 1")
	if !isMissingPackageDB(catErr, dbPath) {
		t.Fatal("missing dpkg status file was not recognized")
	}
	busyboxErr := errors.New("docker exec cat /lib/apk/db/installed: cat: can't open '/lib/apk/db/installed': No such file or directory: exit status 1")
	if !isMissingPackageDB(busyboxErr, "/lib/apk/db/installed") {
		t.Fatal("busybox missing apk db was not recognized")
	}
}

func TestCollectDockerPreservesPartialContainers(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "vf-dk-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "d.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			_, _ = w.Write([]byte(`[{"Id":"111111111111","Names":["/web"],"Image":"nginx:1.25","State":"running"},{"Id":"222222222222","Names":["/gone"],"Image":"alpine:3.20","State":"running"}]`))
		case "/containers/111111111111/json":
			_, _ = w.Write([]byte(`{"Id":"111111111111","Name":"/web","Config":{"Image":"nginx:1.25","User":"nginx"},"State":{"Status":"running"}}`))
		case "/containers/222222222222/json":
			http.Error(w, "container removed", http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	posture, err := CollectDocker(context.Background(), sockPath)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want %q (err=%v)", got, models.CollectorStatusPartial, err)
	}
	if !posture.Available {
		t.Fatal("partial docker posture must remain Available=true")
	}
	if len(posture.Containers) != 2 || posture.Containers[0].Name != "web" {
		t.Fatalf("partial containers lost: %+v", posture.Containers)
	}
}

func TestCappedBufferTruncationTrimsToStanzaBoundary(t *testing.T) {
	full := "Package: a\nVersion: 1\n\nPackage: b\nVersion: 2\n"

	var buf cappedBuffer
	buf.remaining = 25
	if n, err := buf.Write([]byte(full)); err != nil || n != len(full) {
		t.Fatalf("Write = %d, %v, want %d, nil", n, err, len(full))
	}
	if !buf.truncated {
		t.Fatal("expected capped buffer to be marked truncated")
	}
	if got, want := buf.String(), full[:25]; got != want {
		t.Fatalf("buffer content = %q, want %q", got, want)
	}
	if got, want := trimToStanzaBoundary(buf.String()), "Package: a\nVersion: 1"; got != want {
		t.Fatalf("trimmed = %q, want %q", got, want)
	}

	if got := trimToStanzaBoundary("Package: partial"); got != "" {
		t.Fatalf("trim without stanza boundary = %q, want empty", got)
	}

	var exact cappedBuffer
	exact.remaining = len(full)
	if _, err := exact.Write([]byte(full)); err != nil {
		t.Fatalf("write exact: %v", err)
	}
	if exact.truncated {
		t.Fatal("exact-fit buffer should not be marked truncated")
	}
	if got, want := trimToStanzaBoundary(exact.String()), "Package: a\nVersion: 1"; got != want {
		t.Fatalf("trimmed exact = %q, want %q", got, want)
	}
}

func TestTruncateRunes(t *testing.T) {
	if got := truncateRunes("héllo", 2); got != "hé" {
		t.Fatalf("truncateRunes unicode = %q, want %q", got, "hé")
	}
	invalid := "ok\xffrest"
	if got := truncateRunes(invalid, 3); got != "ok\xff" {
		t.Fatalf("truncateRunes invalid prefix = %q, want %q", got, "ok\xff")
	}
	if got := truncateRunes(invalid, 32); got != invalid {
		t.Fatalf("truncateRunes under limit = %q, want %q", got, invalid)
	}
	if got := truncateRunes("abc", 0); got != "" {
		t.Fatalf("truncateRunes zero limit = %q, want empty", got)
	}
}

func TestPackageDBFingerprint(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status")
	if got := PackageDBFingerprint([]string{filepath.Join(t.TempDir(), "missing")}); got != "" {
		t.Fatalf("missing path fingerprint = %q, want empty", got)
	}

	if err := os.WriteFile(path, []byte("Package: bash\n"), 0o644); err != nil {
		t.Fatalf("write package db: %v", err)
	}
	first := PackageDBFingerprint([]string{path})
	if len(first) != 24 {
		t.Fatalf("fingerprint length = %d, want 24 (%q)", len(first), first)
	}
	if _, err := hex.DecodeString(first); err != nil {
		t.Fatalf("fingerprint %q is not hex: %v", first, err)
	}

	if err := os.WriteFile(path, []byte("Package: bash\nPackage: curl\n"), 0o644); err != nil {
		t.Fatalf("rewrite package db: %v", err)
	}
	resized := PackageDBFingerprint([]string{path})
	if resized == first {
		t.Error("size change did not change the fingerprint")
	}

	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, base, base); err != nil {
		t.Fatalf("set mtime: %v", err)
	}
	touched := PackageDBFingerprint([]string{path})
	if touched == resized {
		t.Error("mtime change did not change the fingerprint")
	}

	if err := os.Chtimes(path, base.Add(time.Hour), base.Add(time.Hour)); err != nil {
		t.Fatalf("set mtime: %v", err)
	}
	if again := PackageDBFingerprint([]string{path}); again == touched {
		t.Error("second mtime change did not change the fingerprint")
	}
}

func newSelfSignedCert(t *testing.T, notBefore, notAfter time.Time, dnsNames ...string) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: dnsNames[0]},
		DNSNames:              dnsNames,
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newCertPEMWithKey(t *testing.T, key crypto.Signer, notBefore, notAfter time.Time) []byte {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "key.example.test"},
		DNSNames:              []string{"key.example.test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func newCertChain(t *testing.T, notBefore, notAfter time.Time) (caPEM, leafPEM []byte) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ca key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca certificate: %v", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "leaf.example.test"},
		DNSNames:              []string{"leaf.example.test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caTemplate, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf certificate: %v", err)
	}

	caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	return caPEM, leafPEM
}

func findSocket(t *testing.T, sockets []models.ListeningSocket, protocol, bind string, port int) models.ListeningSocket {
	t.Helper()
	for _, socket := range sockets {
		if socket.Protocol == protocol && socket.BindAddress == bind && socket.Port == port {
			return socket
		}
	}
	t.Fatalf("socket %s %s:%d not found in %+v", protocol, bind, port, sockets)
	return models.ListeningSocket{}
}

func findRule(t *testing.T, rules []models.FirewallRule, port string) models.FirewallRule {
	t.Helper()
	for _, rule := range rules {
		if rule.Port == port {
			return rule
		}
	}
	t.Fatalf("rule for port %s not found in %+v", port, rules)
	return models.FirewallRule{}
}

func findDockerPort(t *testing.T, ports []models.DockerPortBinding, hostPort int) models.DockerPortBinding {
	t.Helper()
	for _, port := range ports {
		if port.HostPort == hostPort {
			return port
		}
	}
	t.Fatalf("host port %d not found in %+v", hostPort, ports)
	return models.DockerPortBinding{}
}

func TestSafeCommandEnvStripsVulnfrogSecrets(t *testing.T) {
	t.Setenv("VULNFROG_AGENT_TOKEN", "agent-secret")
	t.Setenv("VULNFROG_ENROLL_TOKEN", "enroll-secret")
	t.Setenv("vulnfrog_enrollment_token", "lower-secret")

	env := safeCommandEnv()
	joined := strings.Join(env, "\n")
	for _, leaked := range []string{"agent-secret", "enroll-secret", "lower-secret"} {
		if strings.Contains(joined, leaked) {
			t.Fatalf("safeCommandEnv leaked %q: %v", leaked, env)
		}
	}
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(strings.ToUpper(name), "VULNFROG_") {
			t.Fatalf("safeCommandEnv kept %q", entry)
		}
	}
	if !strings.Contains(joined, safePathEnv) {
		t.Fatalf("safeCommandEnv dropped safe PATH: %v", env)
	}
}

func TestRunCommandCappedCapsOutput(t *testing.T) {
	script := filepath.Join(t.TempDir(), "emit.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'abcdefghij'\n"), 0o755); err != nil {
		t.Fatalf("write script: %v", err)
	}

	out, err := runCommandCapped(context.Background(), 4, script)
	if err != nil {
		t.Fatalf("runCommandCapped: %v", err)
	}
	if string(out) != "abcd" {
		t.Fatalf("runCommandCapped output = %q, want %q", out, "abcd")
	}

	full, err := runCommandCapped(context.Background(), 1024, script)
	if err != nil {
		t.Fatalf("runCommandCapped under cap: %v", err)
	}
	if string(full) != "abcdefghij" {
		t.Fatalf("runCommandCapped under cap = %q", full)
	}
}

func makeSingleFileTar(t *testing.T, name, content string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{
		Name:     name,
		Mode:     0o644,
		Size:     int64(len(content)),
		Typeflag: tar.TypeReg,
	}); err != nil {
		t.Fatalf("tar header: %v", err)
	}
	if _, err := tw.Write([]byte(content)); err != nil {
		t.Fatalf("tar write: %v", err)
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func TestCollectContainerPackagesArchiveAPIAndImageIDDedup(t *testing.T) {
	// Unix socket path must stay short (<104 bytes on macOS).
	sockDir, err := os.MkdirTemp("", "vf-dock-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "docker.sock")

	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	dpkgTar := makeSingleFileTar(t, "status", "Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n")
	apkTar := makeSingleFileTar(t, "installed", "P:busybox\nV:1.36.1-r5\n\n")
	dpkgV2Tar := makeSingleFileTar(t, "status", "Package: openssl\nStatus: install ok installed\nVersion: 3.0.15-1~deb12u1\n\n")

	var debHits, apkHits, v2Hits, mutHits atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Query().Get("path")
		switch {
		case strings.Contains(r.URL.Path, "/containers/aaaa11111111/archive") ||
			strings.Contains(r.URL.Path, "/containers/aaaa22222222/archive") ||
			strings.Contains(r.URL.Path, "/containers/aaaa33333333/archive"):
			if path == "/var/lib/dpkg/status" {
				debHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(dpkgTar)
				return
			}
		case strings.Contains(r.URL.Path, "/containers/dddd11111111/archive"):
			if path == "/var/lib/dpkg/status" {
				mutHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(dpkgV2Tar)
				return
			}
		case strings.Contains(r.URL.Path, "/containers/bbbb11111111/archive"):
			if path == "/var/lib/dpkg/status" {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"message":"Could not find the file /var/lib/dpkg/status in container bbbb11111111"}`))
				return
			}
			if path == "/lib/apk/db/installed" {
				apkHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(apkTar)
				return
			}
		case strings.Contains(r.URL.Path, "/containers/cccc11111111/archive"):
			if path == "/var/lib/dpkg/status" {
				v2Hits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(dpkgV2Tar)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message":"Could not find the file in container"}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()

	docker := models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{
			// Read-only replicas sharing ImageID safely deduplicate to 1 archive read.
			{ID: "aaaa11111111", Name: "web-1", Image: "app:latest", ImageID: "sha256:deb1", ReadOnlyRootfs: true, State: "running"},
			{ID: "aaaa22222222", Name: "web-2", Image: "app:latest", ImageID: "sha256:deb1", ReadOnlyRootfs: true, State: "running"},
			{ID: "aaaa33333333", Name: "web-3", Image: "app:latest", ImageID: "sha256:deb1", ReadOnlyRootfs: true, State: "running"},
			// Mutable container with the SAME ImageID must still be read independently to catch writable-layer updates.
			{ID: "dddd11111111", Name: "web-mutable", Image: "app:latest", ImageID: "sha256:deb1", ReadOnlyRootfs: false, State: "running"},
			// Same mutable tag app:latest but different ImageID must NOT collapse with sha256:deb1.
			{ID: "cccc11111111", Name: "web-new", Image: "app:latest", ImageID: "sha256:deb2", ReadOnlyRootfs: true, State: "running"},
			{ID: "bbbb11111111", Name: "alpine-1", Image: "alpine:3.19", ImageID: "sha256:apk1", ReadOnlyRootfs: true, State: "running"},
		},
	}

	pkgs, err := CollectContainerPackages(context.Background(), docker, sockPath)
	if err != nil {
		t.Fatalf("CollectContainerPackages: %v", err)
	}
	if debHits.Load() != 1 || mutHits.Load() != 1 || v2Hits.Load() != 1 || apkHits.Load() != 1 {
		t.Fatalf("archive hits = (deb:%d, mut:%d, v2:%d, apk:%d), want (1, 1, 1, 1)", debHits.Load(), mutHits.Load(), v2Hits.Load(), apkHits.Load())
	}
	if len(pkgs) != 6 {
		t.Fatalf("packages len = %d, want 6: %+v", len(pkgs), pkgs)
	}
	byContainer := make(map[string]models.ContainerPackageInfo, len(pkgs))
	for _, p := range pkgs {
		byContainer[p.ContainerID] = p
	}
	if byContainer["aaaa22222222"].ContainerName != "web-2" || byContainer["aaaa22222222"].Version != "3.0.11-1~deb12u2" {
		t.Fatalf("deduped replica web-2 wrong: %+v", byContainer["aaaa22222222"])
	}
	if byContainer["dddd11111111"].Version != "3.0.15-1~deb12u1" {
		t.Fatalf("mutable container with same ImageID was wrongly deduped: %+v", byContainer["dddd11111111"])
	}
	if byContainer["cccc11111111"].Version != "3.0.15-1~deb12u1" {
		t.Fatalf("different ImageID with same tag misattributed: %+v", byContainer["cccc11111111"])
	}
	if byContainer["bbbb11111111"].Name != "busybox" {
		t.Fatalf("alpine container package missing: %+v", byContainer["bbbb11111111"])
	}
}

func TestCollectAllTwoStageDeterministicOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	facts := CollectAll(ctx, Options{
		Mode:           models.SnapshotModeFast,
		CommandTimeout: time.Second,
		DockerSocket:   filepath.Join(t.TempDir(), "missing.sock"),
		FIMPaths:       []string{filepath.Join(t.TempDir(), "missing-fim")},
	})
	wantOrder := []string{"host", "ports", "firewall", "ssh", "docker", "processes", "services", "fim", "compliance"}
	if len(facts.Collectors) != len(wantOrder) {
		t.Fatalf("collectors len = %d, want %d (%+v)", len(facts.Collectors), len(wantOrder), facts.Collectors)
	}
	for i, name := range wantOrder {
		if facts.Collectors[i].Name != name {
			t.Fatalf("collectors[%d] = %q, want %q", i, facts.Collectors[i].Name, name)
		}
		if _, ok := facts.CollectorReports[name]; !ok {
			t.Fatalf("missing CollectorReport for %q", name)
		}
	}
}
