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
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/netutil"
	"github.com/lilfrogdev/vulnfrog/internal/store"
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
	t.Parallel()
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
	t.Parallel()
	if got := ParseProcUptime("123456.78 987654.32\n"); got != 123456 {
		t.Fatalf("uptime = %d, want 123456", got)
	}
	if got := ParseProcUptime(""); got != 0 {
		t.Fatalf("uptime = %d, want 0", got)
	}
}

func TestIsPublicBind(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestCorrelateSocketsWithDockerFamilyAndExplicitNamePrecedence(t *testing.T) {
	t.Parallel()
	v4 := models.DockerContainer{
		ID: "v4container111", Name: "web-v4", State: "running",
		Ports: []models.DockerPortBinding{{HostIP: "0.0.0.0", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
	}
	v6 := models.DockerContainer{
		ID: "v6container222", Name: "web-v6", State: "running",
		Ports: []models.DockerPortBinding{{HostIP: "::", HostPort: 8080, ContainerPort: 80, Protocol: "tcp"}},
	}
	for _, tc := range []struct {
		name       string
		containers []models.DockerContainer
	}{
		{"v4_first", []models.DockerContainer{v4, v6}},
		{"v6_first", []models.DockerContainer{v6, v4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sockets := []models.ListeningSocket{
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, Public: true},
				{Protocol: "tcp", BindAddress: "::", Port: 8080, Public: true},
				{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 8080, ContainerName: "explicit-owner", Public: true},
			}
			result := CorrelateSocketsWithDocker(sockets, models.DockerPosture{Available: true, Containers: tc.containers})
			if result[0].ContainerID != "v4container111" || result[0].ContainerName != "web-v4" {
				t.Fatalf("v4 socket = %q/%q, want v4container111/web-v4", result[0].ContainerID, result[0].ContainerName)
			}
			if result[1].ContainerID != "v6container222" || result[1].ContainerName != "web-v6" {
				t.Fatalf("v6 socket = %q/%q, want v6container222/web-v6", result[1].ContainerID, result[1].ContainerName)
			}
			if result[2].ContainerName != "explicit-owner" || result[2].ContainerID != "" {
				t.Fatalf("explicit name socket overwritten: %+v", result[2])
			}
		})
	}

	t.Run("ambiguous host network containers stay unassigned regardless of order", func(t *testing.T) {
		c1 := models.DockerContainer{ID: "hostnet111111", Name: "my-nginx-a", State: "running", HostNetwork: true}
		c2 := models.DockerContainer{ID: "hostnet222222", Name: "my-nginx-b", State: "running", HostNetwork: true}
		for _, order := range [][]models.DockerContainer{{c1, c2}, {c2, c1}} {
			sockets := []models.ListeningSocket{{Protocol: "tcp", BindAddress: "0.0.0.0", Port: 9100, Process: "nginx", Public: true}}
			result := CorrelateSocketsWithDocker(sockets, models.DockerPosture{Available: true, Containers: order})
			if result[0].ContainerID != "" || result[0].ContainerName != "" {
				t.Fatalf("ambiguous host-network containers assigned arbitrarily: %+v", result[0])
			}
		}
	})
}

func TestParseUFWStatus(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

var testParseCertRSAPublicKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

func TestParseCertPEMPublicKeyMetadata(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	rsa2048, err := testParseCertRSAPublicKey()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	if len(facts.Collectors) != 15 {
		t.Errorf("got %d collector statuses, want 15", len(facts.Collectors))
	}
	if facts.LoadedLibraries == nil {
		t.Error("LoadedLibraries is nil")
	}
	if facts.CollectionMode != models.CollectionModeStandard {
		t.Errorf("CollectionMode = %q, want %q", facts.CollectionMode, models.CollectionModeStandard)
	}
}

func TestCollectFastSkipsSlowCollectors(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond})

	names := []string{
		"host", "ports", "firewall", "ssh", "docker", "processes", "services",
		"fim", "compliance", "packages", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets",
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
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	facts := CollectFast(ctx, Options{CommandTimeout: time.Millisecond})
	if len(facts.Collectors) != 9 {
		t.Fatalf("got %d legacy collector statuses, want 9", len(facts.Collectors))
	}
	if len(facts.CollectorReports) != 15 {
		t.Fatalf("got %d collector reports, want 15", len(facts.CollectorReports))
	}

	for _, name := range []string{"packages", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets"} {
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestParseDpkgStatusHeldAndMalformedStanzas(t *testing.T) {
	t.Parallel()
	raw := `Package: heldpkg
Status: hold ok installed
Version: 1.2.3
Architecture: amd64

Package: goodpkg
Status: install ok installed
Version: 4.5.6
Architecture: amd64

Package: brokenpkg
Status: install ok installed
Architecture: amd64

garbage line without colon

Package: removed
Status: deinstall ok config-files
Version: 1.0
`
	ctr := models.DockerContainer{ID: "abc123", Name: "web", Image: "debian:12"}
	packages := ParseDpkgStatus(raw, ctr)
	if len(packages) != 2 || packages[0].Name != "heldpkg" || packages[1].Name != "goodpkg" {
		t.Fatalf("packages = %+v, want heldpkg and goodpkg preserved", packages)
	}
}

func TestCollectContainerPackagesMalformedDatabaseFails(t *testing.T) {
	t.Parallel()
	posture := models.DockerPosture{
		Available:  true,
		Containers: []models.DockerContainer{{ID: "aa1122334455", Name: "api", State: "running", Image: "debian:12"}},
	}
	source := &fakeContainerSource{readFn: func(_ context.Context, _ string, kind PackageDBKind) ([]byte, error) {
		if kind == PackageDBKindDpkg {
			return []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\ngarbage\n\n"), nil
		}
		return nil, errContainerFileNotFound
	}}
	_, err := collectContainerPackagesWithSource(context.Background(), posture, source)
	if got := statusOf(t, err); got != models.CollectorStatusUnavailable {
		t.Fatalf("malformed database status = %q, want unavailable (err=%v)", got, err)
	}
}

func TestParseApkInstalled(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

func TestCollectDockerPreservesPartialContainers(t *testing.T) {
	t.Parallel()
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
		w.Header().Set("Content-Type", "application/json")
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestCryptoAssetsSkippedOrUnsupportedDoesNotCreateCollectorGap(t *testing.T) {
	t.Parallel()
	for _, status := range []string{models.CollectorStatusSkipped, models.CollectorStatusUnsupported} {
		facts := models.SnapshotFacts{
			CollectorReports: map[string]models.CollectorReport{
				"host":          {Status: models.CollectorStatusComplete, Authoritative: true},
				"crypto_assets": {Status: status, Authoritative: false},
			},
		}
		if store.HasCollectorGap(facts) {
			t.Fatalf("crypto_assets status %q created a collector gap", status)
		}
		facts.CollectorReports["crypto_assets"] = models.CollectorReport{Status: models.CollectorStatusPartial, Authoritative: false}
		if !store.HasCollectorGap(facts) {
			t.Fatal("partial crypto_assets must create a collector gap")
		}
	}
}

func TestCollectorTruncationStatusHelpers(t *testing.T) {
	t.Parallel()
	err := truncatedStatusError(models.CollectorStatusPartial, errors.New("cut short"))
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want partial", got)
	}
	if !isTruncatedError(err) {
		t.Fatal("truncatedStatusError must satisfy IsTruncated")
	}
	var ce collectorStatusError
	if !errors.As(err, &ce) || !ce.IsTruncated() {
		t.Fatalf("collectorStatusError.IsTruncated = false for %v", err)
	}
	if isTruncatedError(statusError(models.CollectorStatusPartial, errors.New("ordinary partial"))) {
		t.Fatal("statusError must not report truncation")
	}
	if isTruncatedError(nil) {
		t.Fatal("nil error must not report truncation")
	}
}

func TestCollectAllReportFreshnessContract(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond, EvidenceEpoch: "epoch-contract-1"})
	if facts.EvidenceEpoch != "epoch-contract-1" {
		t.Fatalf("EvidenceEpoch = %q", facts.EvidenceEpoch)
	}
	if facts.CollectionMode != models.CollectionModeStandard {
		t.Fatalf("CollectionMode = %q, want standard", facts.CollectionMode)
	}
	if len(facts.CollectorReports) != 15 {
		t.Fatalf("reports = %d, want 15", len(facts.CollectorReports))
	}
	for name, report := range facts.CollectorReports {
		if report.CoverageVersion != models.CurrentCoverageVersion {
			t.Errorf("%s coverage_version = %d, want %d", name, report.CoverageVersion, models.CurrentCoverageVersion)
		}
		if report.StartedAt.IsZero() {
			t.Errorf("%s missing started_at", name)
		}
		if report.CollectedAt.IsZero() {
			t.Errorf("%s missing collected_at", name)
		}
		if report.CollectedAt.Before(report.StartedAt) {
			t.Errorf("%s inverted timestamps: %+v", name, report)
		}
		if report.Truncated && (report.Authoritative || report.Status == models.CollectorStatusComplete) {
			t.Errorf("%s truncated but status=%q authoritative=%v", name, report.Status, report.Authoritative)
		}
		if report.Authoritative && report.Status != models.CollectorStatusComplete {
			t.Errorf("%s authoritative with status %q", name, report.Status)
		}
	}

	fast := CollectFast(ctx, Options{CommandTimeout: time.Millisecond})
	for _, name := range []string{"packages", "tls", "container_packages", "stale_libraries", "loaded_libraries", "crypto_assets"} {
		report := fast.CollectorReports[name]
		if report.Status != models.CollectorStatusSkipped || report.Authoritative {
			t.Errorf("fast %s report = %+v, want skipped non-authoritative", name, report)
		}
		if report.StartedAt.IsZero() || report.CollectedAt.IsZero() {
			t.Errorf("fast %s missing timestamps: %+v", name, report)
		}
		if report.CoverageVersion != models.CurrentCoverageVersion {
			t.Errorf("fast %s coverage_version = %d, want %d", name, report.CoverageVersion, models.CurrentCoverageVersion)
		}
	}
}

func TestCollectAllMarksTruncatedTLSReport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := 0; i <= maxTLSCertFiles; i++ {
		path := filepath.Join(dir, fmt.Sprintf("cert-%03d.pem", i))
		if err := os.WriteFile(path, []byte{}, 0o600); err != nil {
			t.Fatalf("write cert file: %v", err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	facts := CollectAll(ctx, Options{
		Mode:           models.SnapshotModeFull,
		CommandTimeout: 2 * time.Second,
		DockerSocket:   filepath.Join(t.TempDir(), "missing.sock"),
		TLSPaths:       []string{filepath.Join(dir, "*.pem")},
		FIMPaths:       []string{filepath.Join(t.TempDir(), "missing-fim")},
	})
	report := facts.CollectorReports["tls"]
	if !report.Truncated {
		t.Fatalf("tls report = %+v, want truncated", report)
	}
	if report.Status != models.CollectorStatusPartial || report.Authoritative {
		t.Fatalf("tls report = %+v, want partial non-authoritative", report)
	}
}

func TestCollectorReportPortsCompleteFamiliesJSONRoundTrip(t *testing.T) {
	t.Parallel()
	complete := true
	report := models.CollectorReport{
		Status:                models.CollectorStatusComplete,
		Authoritative:         true,
		CoverageVersion:       models.CurrentCoverageVersion,
		PortsCompleteFamilies: &complete,
	}
	raw, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal complete report: %v", err)
	}
	if !strings.Contains(string(raw), `"ports_complete_families":true`) {
		t.Fatalf("complete report JSON = %s, want ports_complete_families true", raw)
	}
	var decoded models.CollectorReport
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal complete report: %v", err)
	}
	if decoded.PortsCompleteFamilies == nil || !*decoded.PortsCompleteFamilies {
		t.Fatalf("complete report round-trip = %+v, want ports_complete_families true", decoded)
	}

	partial := models.CollectorReport{
		Status:          models.CollectorStatusPartial,
		CoverageVersion: models.CurrentCoverageVersion,
	}
	raw, err = json.Marshal(partial)
	if err != nil {
		t.Fatalf("marshal partial report: %v", err)
	}
	if strings.Contains(string(raw), "ports_complete_families") {
		t.Fatalf("partial report JSON = %s, want ports_complete_families omitted", raw)
	}
	decoded = models.CollectorReport{}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal partial report: %v", err)
	}
	if decoded.PortsCompleteFamilies != nil {
		t.Fatalf("partial report round-trip = %+v, want nil ports_complete_families", decoded)
	}
}

func TestParseSSHConfigMetadataFields(t *testing.T) {
	t.Parallel()
	main := `/etc/ssh/sshd_config`
	dropIn := `/etc/ssh/sshd_config.d/50-test.conf`
	files := map[string]string{
		main: `Port 2222
PasswordAuthentication no
Include /etc/ssh/sshd_config.d/*.conf

Match User backup
    PermitRootLogin yes
`,
		dropIn: "MaxAuthTries 4\n",
	}
	config := ParseSSHConfig(files, []string{main})
	if !config.HasMatchBlocks {
		t.Fatal("HasMatchBlocks = false, want true")
	}
	if config.Port != 2222 || config.PasswordAuthentication != "no" || config.MaxAuthTries != 4 {
		t.Fatalf("unexpected parsed values: %+v", config)
	}
	if config.PermitRootLogin != "prohibit-password" {
		t.Fatalf("PermitRootLogin = %q, want default (Match block ignored)", config.PermitRootLogin)
	}
	want := []string{"include", "match", "maxauthtries", "passwordauthentication", "port"}
	if strings.Join(config.ExplicitDirectives, ",") != strings.Join(want, ",") {
		t.Fatalf("ExplicitDirectives = %v, want %v", config.ExplicitDirectives, want)
	}

	noMatch := ParseSSHConfig(map[string]string{main: "Port 22\n"}, []string{main})
	if noMatch.HasMatchBlocks {
		t.Fatal("HasMatchBlocks = true without Match directive")
	}
	if strings.Join(noMatch.ExplicitDirectives, ",") != "port" {
		t.Fatalf("ExplicitDirectives = %v, want [port]", noMatch.ExplicitDirectives)
	}
}

func TestCollectSSHFromRootTracksIncludesAndUnreadable(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	mainPath := filepath.Join(root, "etc", "ssh", "sshd_config")
	if err := os.MkdirAll(filepath.Join(root, "etc", "ssh", "sshd_config.d"), 0o755); err != nil {
		t.Fatalf("mkdir ssh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "ssh", "sshd_config.d", "50-test.conf"), []byte("Port 2222\n"), 0o600); err != nil {
		t.Fatalf("write dropin: %v", err)
	}
	content := "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\nMatch User backup\n    PermitRootLogin yes\n"
	if err := os.WriteFile(mainPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write main: %v", err)
	}
	config, err := collectSSHFromRoot(context.Background(), root)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("match block status = %q, want partial (err=%v)", got, err)
	}
	if config.Port != 2222 || config.PasswordAuthentication != "no" || !config.HasMatchBlocks {
		t.Fatalf("unexpected SSH config: %+v", config)
	}
	if config.EffectiveObserved {
		t.Fatal("EffectiveObserved must be false when Match blocks are present")
	}
	if len(config.ConfigFiles) != 2 {
		t.Fatalf("ConfigFiles = %v, want main and dropin", config.ConfigFiles)
	}

	unreadableRoot := t.TempDir()
	badMain := filepath.Join(unreadableRoot, "etc", "ssh", "sshd_config")
	if err := os.MkdirAll(filepath.Dir(badMain), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(badMain, []byte("Include /etc/ssh/bad[\nPort 22\n"), 0o600); err != nil {
		t.Fatalf("write main: %v", err)
	}
	badConfig, err := collectSSHFromRoot(context.Background(), unreadableRoot)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("unreadable include status = %q, want partial (err=%v)", got, err)
	}
	if len(badConfig.UnreadableIncludes) != 1 || badConfig.UnreadableIncludes[0] != "/etc/ssh/bad[" {
		t.Fatalf("UnreadableIncludes = %v, want [/etc/ssh/bad[]", badConfig.UnreadableIncludes)
	}
	if badConfig.EffectiveObserved {
		t.Fatal("EffectiveObserved must be false when includes are unreadable")
	}
}

func TestApplySSHDEffectiveParsesOutput(t *testing.T) {
	t.Parallel()
	config := ParseSSHConfig(map[string]string{defaultSSHConfigPath: "Port 22\n"}, []string{defaultSSHConfigPath})
	applySSHDEffective(`port 2222
permitrootlogin no
passwordauthentication no
pubkeyauthentication yes
permitemptypasswords no
maxauthtries 4
x11forwarding yes
allowusers alice bob
acceptenv LANG
`, &config)
	if config.Port != 2222 || config.PermitRootLogin != "no" || config.PasswordAuthentication != "no" ||
		config.PubkeyAuthentication != "yes" || config.PermitEmptyPasswords != "no" ||
		config.MaxAuthTries != 4 || config.X11Forwarding != "yes" {
		t.Fatalf("unexpected effective config: %+v", config)
	}
	if strings.Join(config.AllowUsers, ",") != "alice,bob" {
		t.Fatalf("AllowUsers = %v, want alice,bob", config.AllowUsers)
	}
	for _, want := range []string{"allowusers", "maxauthtries", "passwordauthentication", "permitemptypasswords", "permitrootlogin", "port", "pubkeyauthentication", "x11forwarding"} {
		found := false
		for _, directive := range config.ExplicitDirectives {
			if directive == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ExplicitDirectives = %v, missing %q", config.ExplicitDirectives, want)
		}
	}
}

func TestSelectContainerRuntime(t *testing.T) {
	t.Parallel()
	cases := []struct {
		opts        Options
		wantRuntime string
		wantSocket  string
	}{
		{Options{}, "docker", "/var/run/docker.sock"},
		{Options{DockerSocket: "/tmp/docker.sock"}, "docker", "/tmp/docker.sock"},
		{Options{PodmanSocket: "/run/custom.sock"}, "podman", "/run/custom.sock"},
		{Options{DockerSocket: "/tmp/docker.sock", PodmanSocket: "/run/custom.sock"}, "podman", "/run/custom.sock"},
	}
	for _, tc := range cases {
		runtimeName, socket := selectContainerRuntime(tc.opts)
		if runtimeName != tc.wantRuntime || socket != tc.wantSocket {
			t.Errorf("selectContainerRuntime(%+v) = (%q, %q), want (%q, %q)", tc.opts, runtimeName, socket, tc.wantRuntime, tc.wantSocket)
		}
	}
}

func TestCollectDockerPodmanCustomSocketNoDockerCLIFallback(t *testing.T) {
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	marker := filepath.Join(dir, "docker-called")
	script := "#!/bin/sh\necho called > " + marker + "\nexit 0\n"
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
	originalBins := safeBinDirs
	safeBinDirs = []string{binDir}
	defer func() { safeBinDirs = originalBins }()

	sockPath := filepath.Join(dir, "custom.sock")
	if err := os.WriteFile(sockPath, []byte("not a socket"), 0o600); err != nil {
		t.Fatalf("write socket placeholder: %v", err)
	}
	posture, err := collectDockerWithRuntime(context.Background(), "podman", sockPath)
	if got := statusOf(t, err); got != models.CollectorStatusUnavailable {
		t.Fatalf("status = %q, want unavailable (err=%v)", got, err)
	}
	if posture.Available {
		t.Fatal("posture.Available = true, want false")
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("docker CLI was invoked for explicit podman runtime")
	}
}

func TestSelectContainerSocket(t *testing.T) {
	t.Parallel()
	cases := []struct {
		docker, podman, want string
	}{
		{"", "", "/var/run/docker.sock"},
		{"/tmp/docker.sock", "", "/tmp/docker.sock"},
		{"", "/run/podman/podman.sock", "/run/podman/podman.sock"},
		{"/var/run/docker.sock", "/run/podman/podman.sock", "/run/podman/podman.sock"},
		{"/tmp/docker.sock", "/tmp/podman.sock", "/tmp/podman.sock"},
	}
	for _, tc := range cases {
		if got := selectContainerSocket(tc.docker, tc.podman); got != tc.want {
			t.Errorf("selectContainerSocket(%q, %q) = %q, want %q", tc.docker, tc.podman, got, tc.want)
		}
	}
}

func TestDockerImageDigestProvenance(t *testing.T) {
	t.Parallel()
	configDigest := "sha256:" + strings.Repeat("a", 64)
	manifestDigest := "sha256:" + strings.Repeat("b", 64)
	raw := []byte(fmt.Sprintf(`[
  {"Id":"111111111111","Name":"/cfg","Image":"nginx:latest","ImageID":%q,"State":"running"},
  {"Id":"222222222222","Name":"/repo","Image":"nginx:latest","ImageID":%q,"RepoDigests":["nginx@%s"],"State":"running"},
  {"Id":"333333333333","Name":"/tag","Image":"nginx:1.25@%s","State":"running"},
  {"Id":"444444444444","Name":"/bad","Image":"nginx:latest","RepoDigests":["nginx@sha256:short"],"State":"running"}
]`, configDigest, configDigest, manifestDigest, manifestDigest))
	containers, err := ParseDockerInspectJSON(raw)
	if err != nil {
		t.Fatalf("ParseDockerInspectJSON: %v", err)
	}
	if containers[0].ImageDigest != "" || containers[0].ImageID != configDigest {
		t.Errorf("config ID leaked into digest: %+v", containers[0])
	}
	if containers[1].ImageDigest != manifestDigest {
		t.Errorf("repo digest = %q, want %q", containers[1].ImageDigest, manifestDigest)
	}
	if containers[2].ImageDigest != manifestDigest {
		t.Errorf("tag digest = %q, want %q", containers[2].ImageDigest, manifestDigest)
	}
	if containers[3].ImageDigest != "" {
		t.Errorf("invalid digest accepted: %q", containers[3].ImageDigest)
	}
}

func TestCollectDockerTruncatesContainerList(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("/tmp", "vf-dkcap-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sockPath := filepath.Join(dir, "d.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	var list strings.Builder
	list.WriteByte('[')
	for i := 0; i < maxDockerContainers+1; i++ {
		if i > 0 {
			list.WriteByte(',')
		}
		fmt.Fprintf(&list, `{"Id":"%012x","Image":"img","State":"running"}`, i+1)
	}
	list.WriteByte(']')
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/containers/json" {
			_, _ = w.Write([]byte(list.String()))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/json") {
			_, _ = w.Write([]byte(`{"Id":"111111111111","Name":"/c","Config":{"Image":"img"},"State":{"Status":"running"}}`))
			return
		}
		http.NotFound(w, r)
	})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	posture, err := CollectDocker(context.Background(), sockPath)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want partial (err=%v)", got, err)
	}
	if !isTruncatedError(err) {
		t.Fatalf("error %v must report truncation", err)
	}
	if !posture.Available || len(posture.Containers) != maxDockerContainers {
		t.Fatalf("posture available=%v containers=%d, want true/%d", posture.Available, len(posture.Containers), maxDockerContainers)
	}
}

func TestCollectPortsFromProcPartialSources(t *testing.T) {
	t.Parallel()
	header := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	dir := t.TempDir()
	for _, name := range []string{"tcp", "udp"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(header), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	_, err := collectPortsFromProc(context.Background(), nil, nil, dir, t.TempDir(), true, errors.New("ss failed"))
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("missing ipv6 sources status = %q, want partial (%v)", got, err)
	}
	for _, name := range []string{"tcp6", "udp6"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(header), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if _, err := collectPortsFromProc(context.Background(), nil, nil, dir, t.TempDir(), true, errors.New("ss failed")); err != nil {
		t.Fatalf("complete proc sources error = %v", err)
	}
	if err := os.Remove(filepath.Join(dir, "tcp6")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "tcp6"), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := collectPortsFromProc(context.Background(), nil, nil, dir, t.TempDir(), true, errors.New("ss failed")); statusOf(t, err) != models.CollectorStatusPartial {
		t.Fatalf("unreadable source status = %q, want partial", statusOf(t, err))
	}
}

func TestCollectAllAssignsPartialTLSCerts(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	certPath := filepath.Join(dir, "cert.pem")
	now := time.Now().UTC()
	if err := os.WriteFile(certPath, newSelfSignedCert(t, now.Add(-time.Hour), now.Add(24*time.Hour), "example.test"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	facts := CollectAll(ctx, Options{
		Mode:           models.SnapshotModeFull,
		CommandTimeout: 2 * time.Second,
		DockerSocket:   filepath.Join(t.TempDir(), "missing.sock"),
		FIMPaths:       []string{filepath.Join(t.TempDir(), "missing-fim")},
		TLSPaths:       []string{certPath},
		TLSEndpoints:   []string{"127.0.0.1:1"},
	})
	if len(facts.TLSCerts) < 2 {
		t.Fatalf("TLSCerts = %+v, want preserved file cert and failed probe", facts.TLSCerts)
	}
	valid := false
	for _, cert := range facts.TLSCerts {
		if cert.Source == "file" && cert.Target == certPath && cert.Error == "" {
			valid = true
		}
	}
	if !valid {
		t.Fatalf("valid cert missing from partial TLS facts: %+v", facts.TLSCerts)
	}
	report := facts.CollectorReports["tls"]
	if report.Status != models.CollectorStatusPartial || report.Authoritative {
		t.Fatalf("tls report = %+v, want partial non-authoritative", report)
	}
}

func TestEffectiveTLSPaths(t *testing.T) {
	t.Parallel()
	yes, no := true, false
	explicit := []string{"/etc/ssl/certs/custom.pem"}
	cases := []struct {
		name string
		opts Options
		want []string
	}{
		{"unset default opt-in", Options{}, nil},
		{"explicit opt-out", Options{UseDefaultTLSPaths: &no}, nil},
		{"explicit opt-in", Options{UseDefaultTLSPaths: &yes}, DefaultTLSPaths},
		{"explicit paths override opt-out", Options{TLSPaths: explicit, UseDefaultTLSPaths: &no}, explicit},
		{"explicit paths override opt-in", Options{TLSPaths: explicit, UseDefaultTLSPaths: &yes}, explicit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := effectiveTLSPaths(tc.opts)
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("effectiveTLSPaths = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestCollectAllSelectsDefaultTLSPaths(t *testing.T) {
	defaultDir := t.TempDir()
	defaultCert := filepath.Join(defaultDir, "default.pem")
	explicitDir := t.TempDir()
	explicitCert := filepath.Join(explicitDir, "explicit.pem")
	now := time.Now().UTC()
	for _, path := range []string{defaultCert, explicitCert} {
		if err := os.WriteFile(path, newSelfSignedCert(t, now.Add(-time.Hour), now.Add(24*time.Hour), "tls.test"), 0o600); err != nil {
			t.Fatalf("write cert: %v", err)
		}
	}

	original := DefaultTLSPaths
	DefaultTLSPaths = []string{defaultCert}
	t.Cleanup(func() { DefaultTLSPaths = original })

	yes, no := true, false
	cases := []struct {
		name     string
		opts     Options
		wantCert string
	}{
		{"opt-out scans nothing", Options{UseDefaultTLSPaths: &no}, ""},
		{"opt-in inherits defaults", Options{UseDefaultTLSPaths: &yes}, defaultCert},
		{"explicit overrides defaults", Options{TLSPaths: []string{explicitCert}, UseDefaultTLSPaths: &yes}, explicitCert},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			opts := tc.opts
			opts.Mode = models.SnapshotModeFull
			opts.CommandTimeout = 2 * time.Second
			opts.DockerSocket = filepath.Join(t.TempDir(), "missing.sock")
			opts.FIMPaths = []string{filepath.Join(t.TempDir(), "missing-fim")}
			facts := CollectAll(ctx, opts)
			if tc.wantCert == "" {
				if len(facts.TLSCerts) != 0 {
					t.Fatalf("TLSCerts = %+v, want none", facts.TLSCerts)
				}
				return
			}
			if len(facts.TLSCerts) != 1 || facts.TLSCerts[0].Target != tc.wantCert {
				t.Fatalf("TLSCerts = %+v, want single cert %s", facts.TLSCerts, tc.wantCert)
			}
		})
	}
}

func TestCollectAllNodePostureExcludesTLSAndFIM(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatalf("mkdir etc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "os-release"), []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\n"), 0o600); err != nil {
		t.Fatalf("write os-release: %v", err)
	}
	now := time.Now().UTC()
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	if err := os.WriteFile(certPath, newSelfSignedCert(t, now.Add(-time.Hour), now.Add(24*time.Hour), "node.test"), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	fimPath := filepath.Join(t.TempDir(), "watched")
	if err := os.WriteFile(fimPath, []byte("data"), 0o600); err != nil {
		t.Fatalf("write fim file: %v", err)
	}
	yes := true
	facts := CollectAll(context.Background(), Options{
		NodePosture:        true,
		NodeName:           "node-alpha",
		HostRoot:           root,
		Mode:               models.SnapshotModeFull,
		TLSPaths:           []string{certPath},
		UseDefaultTLSPaths: &yes,
		FIMPaths:           []string{fimPath},
	})
	if len(facts.TLSCerts) != 0 || len(facts.FIM) != 0 {
		t.Fatalf("node posture collected TLS/FIM: tls=%d fim=%d", len(facts.TLSCerts), len(facts.FIM))
	}
	for _, name := range []string{"tls", "fim"} {
		if report := facts.CollectorReports[name]; report.Status != models.CollectorStatusUnsupported {
			t.Errorf("%s report = %+v, want unsupported", name, report)
		}
	}
}

func TestMissingPodmanSocketReportsUnavailable(t *testing.T) {
	t.Parallel()
	missing := filepath.Join(t.TempDir(), "podman.sock")
	_, err := collectDockerWithRuntime(context.Background(), "podman", missing)
	if err == nil {
		t.Fatalf("expected error for missing podman socket")
	}
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusUnavailable {
		t.Fatalf("missing podman socket status = %v, want %s", err, models.CollectorStatusUnavailable)
	}
}

func TestCollectAllEvidenceSchemaVersionAndCapabilities(t *testing.T) {
	t.Run("canceled collection", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond})
		if facts.EvidenceSchemaVersion != models.CurrentEvidenceSchemaVersion {
			t.Fatalf("EvidenceSchemaVersion = %d, want %d", facts.EvidenceSchemaVersion, models.CurrentEvidenceSchemaVersion)
		}
		wantCaps := []string{models.CapabilityEvidenceCoverageV1}
		if facts.Host.KernelObservation != nil && facts.Host.KernelObservation.State == models.ObservationStatePresent {
			wantCaps = append(wantCaps, models.CapabilityKernelPosture)
		}
		if len(facts.AgentCapabilities) != len(wantCaps) {
			t.Fatalf("AgentCapabilities = %v, want %v", facts.AgentCapabilities, wantCaps)
		}
		for i := range wantCaps {
			if facts.AgentCapabilities[i] != wantCaps[i] {
				t.Fatalf("AgentCapabilities = %v, want %v", facts.AgentCapabilities, wantCaps)
			}
		}
		for name, report := range facts.CollectorReports {
			if report.SchemaVersion != models.CurrentEvidenceSchemaVersion {
				t.Errorf("%s SchemaVersion = %d, want %d", name, report.SchemaVersion, models.CurrentEvidenceSchemaVersion)
			}
			if report.Observation != nil {
				if err := models.ValidateObservation(*report.Observation); err != nil {
					t.Errorf("%s invalid observation: %v", name, err)
				}
				if report.Observation.State == models.ObservationStateUnknown && (report.Authoritative || report.Status == models.CollectorStatusComplete) {
					t.Errorf("%s has unknown observation on authoritative/complete report: %+v", name, report)
				}
			}
		}
	})

	t.Run("process exe capability on linux", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		facts := CollectAll(ctx, Options{CommandTimeout: time.Millisecond, ProcessExeInspection: true})
		want := []string{models.CapabilityEvidenceCoverageV1}
		if facts.Host.KernelObservation != nil && facts.Host.KernelObservation.State == models.ObservationStatePresent {
			want = append(want, models.CapabilityKernelPosture)
		}
		if runtime.GOOS == "linux" {
			want = append(want, models.CapabilityProcessExeInspection)
			sort.Strings(want)
			if len(facts.AgentCapabilities) != len(want) {
				t.Fatalf("AgentCapabilities = %v, want sorted %v", facts.AgentCapabilities, want)
			}
			for i := range want {
				if facts.AgentCapabilities[i] != want[i] {
					t.Fatalf("AgentCapabilities = %v, want sorted %v", facts.AgentCapabilities, want)
				}
			}
			report := facts.CollectorReports["processes"]
			if len(report.Capabilities) != 1 || report.Capabilities[0] != models.CapabilityProcessExeInspection {
				t.Fatalf("processes capabilities = %v, want [%s]", report.Capabilities, models.CapabilityProcessExeInspection)
			}
		} else if len(facts.AgentCapabilities) != len(want) {
			t.Fatalf("AgentCapabilities on non-linux = %v, want %v", facts.AgentCapabilities, want)
		}
	})

	t.Run("container preload capability requires active socket", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "vf-cap-*")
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
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/containers/json" {
				_, _ = w.Write([]byte(`[]`))
				return
			}
			http.NotFound(w, r)
		})}
		go func() { _ = srv.Serve(ln) }()
		t.Cleanup(func() { _ = srv.Close() })

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		facts := CollectAll(ctx, Options{
			Mode:                  models.SnapshotModeFast,
			CommandTimeout:        2 * time.Second,
			DockerSocket:          sockPath,
			ContainerPreloadCheck: true,
			FIMPaths:              []string{filepath.Join(t.TempDir(), "missing-fim")},
		})
		hasCapability := false
		for _, cap := range facts.AgentCapabilities {
			if cap == models.CapabilityContainerPreloadCheck {
				hasCapability = true
			}
		}
		if !hasCapability {
			t.Fatalf("AgentCapabilities = %v, missing %s", facts.AgentCapabilities, models.CapabilityContainerPreloadCheck)
		}
		report := facts.CollectorReports["docker"]
		if len(report.Capabilities) != 1 || report.Capabilities[0] != models.CapabilityContainerPreloadCheck {
			t.Fatalf("docker capabilities = %v, want [%s]", report.Capabilities, models.CapabilityContainerPreloadCheck)
		}
		if report.Status != models.CollectorStatusComplete || !report.Authoritative {
			t.Fatalf("docker report = %+v, want complete authoritative", report)
		}
		for i := 1; i < len(facts.AgentCapabilities); i++ {
			if facts.AgentCapabilities[i-1] > facts.AgentCapabilities[i] {
				t.Fatalf("AgentCapabilities not sorted: %v", facts.AgentCapabilities)
			}
		}

		withoutOptIn := CollectAll(ctx, Options{
			Mode:           models.SnapshotModeFast,
			CommandTimeout: 2 * time.Second,
			DockerSocket:   sockPath,
			FIMPaths:       []string{filepath.Join(t.TempDir(), "missing-fim")},
		})
		for _, cap := range withoutOptIn.AgentCapabilities {
			if cap == models.CapabilityContainerPreloadCheck {
				t.Fatalf("container preload capability present without opt-in: %v", withoutOptIn.AgentCapabilities)
			}
		}
	})
}

func TestCollectAllPreservesPartialFIMEntriesFromError(t *testing.T) {
	tooLongPath := "/" + strings.Repeat("a", 5000)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	facts := CollectAll(ctx, Options{
		Mode:           models.SnapshotModeFast,
		CommandTimeout: 2 * time.Second,
		DockerSocket:   filepath.Join(t.TempDir(), "missing.sock"),
		FIMPaths:       []string{tooLongPath},
	})
	report := facts.CollectorReports["fim"]
	if report.Status != models.CollectorStatusPartial || report.Authoritative {
		t.Fatalf("fim report = %+v, want partial non-authoritative", report)
	}
	found := false
	for _, entry := range facts.FIM {
		if entry.Path == tooLongPath {
			found = true
			if entry.Observation == nil || entry.Observation.State != models.ObservationStateUnknown || entry.Observation.Reason != models.ObservationReasonPartial {
				t.Fatalf("too-long FIM entry observation = %+v, want unknown/partial", entry.Observation)
			}
		}
	}
	if !found {
		t.Fatalf("partial FIM entries dropped on error: %d entries", len(facts.FIM))
	}
}

func TestDockerContainerIdentityValidation(t *testing.T) {
	upper := strings.ToUpper(strings.Repeat("ab", 32))
	short := "abcdef012345"
	badHex := strings.Repeat("a", 63) + "g"
	raw := []byte(fmt.Sprintf(`[
		{"Id":%q,"Name":"/upper","State":"running"},
		{"Id":%q,"Name":"/short","State":"running"},
		{"Id":%q,"Name":"/bad","State":"running"}
	]`, upper, short, badHex))
	containers, err := parseDockerInspectJSONWithRuntime(raw, "weird")
	if err != nil {
		t.Fatalf("parseDockerInspectJSONWithRuntime: %v", err)
	}
	if len(containers) != 3 {
		t.Fatalf("containers len = %d, want 3", len(containers))
	}
	if containers[0].FullID != strings.ToLower(upper) || len(containers[0].FullID) != 64 {
		t.Fatalf("FullID = %q, want normalized 64-hex id", containers[0].FullID)
	}
	if containers[0].Runtime != "docker" {
		t.Fatalf("Runtime = %q, want canonical docker", containers[0].Runtime)
	}
	if containers[1].FullID != "" || containers[1].ID != short {
		t.Fatalf("short id container = %+v, want empty FullID and short ID", containers[1])
	}
	if containers[2].FullID != "" {
		t.Fatalf("non-hex full id accepted: %+v", containers[2])
	}
	rawPodman := []byte(fmt.Sprintf(`[{"Id":%q,"State":"running"}]`, upper))
	podmanContainers, err := parseDockerInspectJSONWithRuntime(rawPodman, "podman")
	if err != nil {
		t.Fatalf("parse podman: %v", err)
	}
	if len(podmanContainers) != 1 || podmanContainers[0].Runtime != "podman" {
		t.Fatalf("podman containers = %+v, want canonical podman runtime", podmanContainers)
	}
}

func TestCollectDockerPreloadSkipsUnverifiedContainerIdentity(t *testing.T) {
	fullA := strings.Repeat("a", 64)
	fullB := strings.Repeat("b", 64)

	run := func(t *testing.T, listJSON string, inspectHandler func(http.ResponseWriter, *http.Request)) (models.DockerPosture, error, int32) {
		t.Helper()
		var archiveRequests atomic.Int32
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.URL.Path == "/containers/json":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(listJSON))
			case strings.HasSuffix(r.URL.Path, "/archive"):
				archiveRequests.Add(1)
				http.NotFound(w, r)
			case inspectHandler != nil:
				inspectHandler(w, r)
			default:
				http.NotFound(w, r)
			}
		})
		posture, _, err := collectDockerWithOptions(context.Background(), "docker", sockPath, true)
		return posture, err, archiveRequests.Load()
	}

	t.Run("failed inspect", func(t *testing.T) {
		posture, err, archiveRequests := run(t,
			fmt.Sprintf(`[{"Id":%q,"Names":["/web"],"Image":"img","State":"running"}]`, fullA),
			func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "inspect failed", http.StatusInternalServerError)
			})
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial", got)
		}
		if archiveRequests != 0 {
			t.Fatalf("preload archive requests = %d, want 0", archiveRequests)
		}
		if len(posture.Containers) != 1 {
			t.Fatalf("containers len = %d, want 1", len(posture.Containers))
		}
		obs := posture.Containers[0].PreloadObservation
		if obs == nil || obs.State != models.ObservationStateUnknown ||
			obs.Reason != models.ObservationReasonPartial || obs.Detail != "container_inspect_failed" {
			t.Fatalf("preload observation = %+v, want unknown/partial container_inspect_failed", obs)
		}
	})

	t.Run("short twelve character id", func(t *testing.T) {
		const shortID = "abcdef012345"
		posture, err, archiveRequests := run(t,
			fmt.Sprintf(`[{"Id":%q,"Names":["/web"],"Image":"img","State":"running"}]`, shortID),
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/containers/"+shortID+"/json" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"Id":%q,"Name":"/web","Config":{"Image":"img"},"State":{"Status":"running"}}`, shortID)
			})
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial", got)
		}
		if archiveRequests != 0 {
			t.Fatalf("preload archive requests = %d, want 0", archiveRequests)
		}
		if len(posture.Containers) != 1 {
			t.Fatalf("containers len = %d, want 1", len(posture.Containers))
		}
		obs := posture.Containers[0].PreloadObservation
		if obs == nil || obs.State != models.ObservationStateUnknown ||
			obs.Reason != models.ObservationReasonAmbiguous || obs.Detail != "invalid_or_conflicting_container_identity" {
			t.Fatalf("preload observation = %+v, want unknown/ambiguous invalid identity", obs)
		}
		if posture.Containers[0].FullID != "" {
			t.Fatalf("short id populated FullID: %+v", posture.Containers[0])
		}
	})

	t.Run("conflicting inspect id", func(t *testing.T) {
		posture, err, archiveRequests := run(t,
			fmt.Sprintf(`[{"Id":%q,"Names":["/web"],"Image":"img","State":"running"}]`, fullA),
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/containers/"+fullA[:12]+"/json" {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprintf(w, `{"Id":%q,"Name":"/web","Config":{"Image":"img"},"State":{"Status":"running"}}`, fullB)
			})
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial", got)
		}
		if archiveRequests != 0 {
			t.Fatalf("preload archive requests = %d, want 0", archiveRequests)
		}
		if len(posture.Containers) != 1 {
			t.Fatalf("containers len = %d, want 1", len(posture.Containers))
		}
		obs := posture.Containers[0].PreloadObservation
		if obs == nil || obs.State != models.ObservationStateUnknown ||
			obs.Reason != models.ObservationReasonAmbiguous || obs.Detail != "invalid_or_conflicting_container_identity" {
			t.Fatalf("preload observation = %+v, want unknown/ambiguous identity conflict", obs)
		}
	})

	t.Run("duplicate full ids", func(t *testing.T) {
		listJSON := fmt.Sprintf(`[
			{"Id":%q,"Names":["/one"],"Image":"img","State":"running"},
			{"Id":%q,"Names":["/two"],"Image":"img","State":"running"}
		]`, fullA, fullA)
		posture, err, archiveRequests := run(t, listJSON, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/containers/"+fullA[:12]+"/json" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"Id":%q,"Name":"/one","Config":{"Image":"img"},"State":{"Status":"running"}}`, fullA)
		})
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial", got)
		}
		if archiveRequests != 0 {
			t.Fatalf("preload archive requests = %d, want 0", archiveRequests)
		}
		if len(posture.Containers) != 2 {
			t.Fatalf("containers len = %d, want 2", len(posture.Containers))
		}
		for i, ctr := range posture.Containers {
			obs := ctr.PreloadObservation
			if obs == nil || obs.State != models.ObservationStateUnknown ||
				obs.Reason != models.ObservationReasonAmbiguous || obs.Detail != "invalid_or_conflicting_container_identity" {
				t.Fatalf("container %d preload observation = %+v, want unknown/ambiguous duplicate identity", i, obs)
			}
		}
	})

	t.Run("duplicate full ids across truncation boundary", func(t *testing.T) {
		fullDuplicate := strings.Repeat("a", 64)
		ids := make([]string, maxDockerContainers+1)
		shortToID := make(map[string]string, len(ids))
		shortToState := make(map[string]string, len(ids))
		for i := range ids {
			if i == 0 || i == maxDockerContainers {
				ids[i] = fullDuplicate
			} else {
				ids[i] = fmt.Sprintf("%012x", i+1) + strings.Repeat("0", 52)
			}
			short := ids[i][:12]
			shortToID[short] = ids[i]
			if i == 0 || i == maxDockerContainers {
				shortToState[short] = "running"
			} else {
				shortToState[short] = "exited"
			}
		}
		var list strings.Builder
		list.WriteByte('[')
		for i, id := range ids {
			if i > 0 {
				list.WriteByte(',')
			}
			fmt.Fprintf(&list, `{"Id":%q,"Names":["/c%d"],"Image":"img","State":%q}`, id, i, shortToState[id[:12]])
		}
		list.WriteByte(']')
		posture, err, archiveRequests := run(t, list.String(), func(w http.ResponseWriter, r *http.Request) {
			short := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			id := shortToID[short]
			if id == "" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"Id":%q,"Name":"/c","Config":{"Image":"img"},"State":{"Status":%q}}`, id, shortToState[short])
		})
		if got := statusOf(t, err); got != models.CollectorStatusPartial {
			t.Fatalf("status = %q, want partial", got)
		}
		if archiveRequests != 0 {
			t.Fatalf("preload archive requests = %d, want 0", archiveRequests)
		}
		if len(posture.Containers) != maxDockerContainers {
			t.Fatalf("containers len = %d, want %d", len(posture.Containers), maxDockerContainers)
		}
		obs := posture.Containers[0].PreloadObservation
		if obs == nil || obs.State != models.ObservationStateUnknown ||
			obs.Reason != models.ObservationReasonAmbiguous || obs.Detail != "invalid_or_conflicting_container_identity" {
			t.Fatalf("container 1 preload observation = %+v, want unknown/ambiguous duplicate identity", obs)
		}
	})
}

func TestCollectNodePostureKernelTruncationAndKsplice(t *testing.T) {
	t.Run("inactive sysfs with active ksplice", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.1.0-27-amd64\n")
		writeHostTestFile(t, root, "proc/version", "Linux version 6.1.0-27-amd64 () #1 SMP Debian 6.1.119-1\n")
		writeHostTestFile(t, root, "sys/kernel/livepatch/patch-1/enabled", "0\n")
		if err := os.MkdirAll(filepath.Join(root, "sys", "kernel", "ksplice", "patchA"), 0o755); err != nil {
			t.Fatalf("mkdir ksplice: %v", err)
		}
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-1", HostRoot: root, Mode: models.SnapshotModeFast})
		livepatch := facts.Host.KernelLivepatch
		if livepatch == nil || !livepatch.Active || livepatch.State != models.ObservationStatePresent || livepatch.Provider != "ksplice" {
			t.Fatalf("KernelLivepatch = %+v, want active ksplice", livepatch)
		}
	})

	t.Run("truncated proc version omits capability", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.1.0-27-amd64\n")
		writeHostTestFile(t, root, "proc/version", strings.Repeat("v", maxProcVersionBytes+1))
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-1", HostRoot: root, Mode: models.SnapshotModeFast})
		obs := facts.Host.KernelObservation
		if obs == nil || obs.State != models.ObservationStateUnknown || obs.Reason != models.ObservationReasonTruncated {
			t.Fatalf("KernelObservation = %+v, want unknown/truncated", obs)
		}
		for _, capability := range facts.AgentCapabilities {
			if capability == models.CapabilityKernelPosture {
				t.Fatalf("AgentCapabilities = %v, must omit kernel posture for truncated version", facts.AgentCapabilities)
			}
		}
	})

	t.Run("truncated livepatch enabled", func(t *testing.T) {
		root := t.TempDir()
		writeHostTestFile(t, root, "etc/os-release", "ID=debian\nVERSION_ID=\"12\"\n")
		writeHostTestFile(t, root, "proc/sys/kernel/osrelease", "6.1.0-27-amd64\n")
		writeHostTestFile(t, root, "proc/version", "Linux version 6.1.0-27-amd64 () #1 SMP Debian 6.1.119-1\n")
		writeHostTestFile(t, root, "sys/kernel/livepatch/patch-1/enabled", strings.Repeat("1", maxLivepatchEnabledBytes+1))
		facts := CollectNodePosture(context.Background(), Options{NodeName: "node-1", HostRoot: root, Mode: models.SnapshotModeFast})
		livepatch := facts.Host.KernelLivepatch
		if livepatch == nil || livepatch.State != models.ObservationStateUnknown ||
			livepatch.Reason != models.ObservationReasonTruncated ||
			livepatch.Detail != "livepatch_enabled_truncated" {
			t.Fatalf("KernelLivepatch = %+v, want unknown/truncated", livepatch)
		}
	})
}
