package analyzer

import (
	"fmt"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func referencePackageRunning(x *snapshotIndex, name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return false
	}
	if _, ok := x.runningContainerPkgs[name]; ok {
		return true
	}
	keywords := processKeywords(name)
	for _, v := range x.running {
		if matchesProcessKeywords(v, name, keywords) {
			return true
		}
	}
	for p := range x.runningContainerPkgs {
		if packageMatches(p, name) {
			return true
		}
	}
	return false
}

func TestPackageRunningMatchesReference(t *testing.T) {
	facts := models.SnapshotFacts{
		Processes: []models.ProcessInfo{
			{Comm: "nginx", Args: "-g daemon off;"},
			{Comm: "sshd", Args: "-D"},
			{Comm: "postgres", Args: "-D"},
			{Comm: "redis-server", Args: "*:6379"},
			{Comm: "xz", Args: "--version"},
			{Comm: "top", Args: "-b"},
		},
		Services: []models.ServiceInfo{
			{Unit: "cron.service", ActiveState: "active", Process: "cron", Description: "Periodic command scheduler"},
			{Unit: "mariadb.service", ActiveState: "active", Process: "mariadbd", Description: "MariaDB database server"},
			{Unit: "sleepysvc.service", ActiveState: "inactive", Process: "sleepysvc", Description: "inactive daemon"},
		},
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "c_web", Name: "web", Image: "nginx:1.25", State: "running"},
			{ID: "c_db", Name: "db", Image: "postgres:16", State: "running"},
			{ID: "c_cache", Name: "cache", Image: "redis:7", State: "running"},
			{ID: "c_runtime", Name: "runtime", Image: "runtime:1.0", State: "running"},
			{ID: "c_old", Name: "old", Image: "redis:6", State: "exited"},
		}},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c_web", ContainerName: "web", Name: "  NGINX:AMD64 ", Ecosystem: "Debian"},
			{ContainerID: "c_web", ContainerName: "web", Name: "openssh-server", Ecosystem: "Debian"},
			{ContainerID: "c_web", ContainerName: "web", Name: "libssl3t64", Ecosystem: "Debian"},
			{ContainerID: "c_web", ContainerName: "web", Name: "python3-cryptography", Ecosystem: "Debian"},
			{ContainerID: "c_web", ContainerName: "web", Name: "libunusual", Ecosystem: "Debian"},
			{ContainerID: "c_web", ContainerName: "web", Name: "widget:amd64:arm64", Ecosystem: "Debian"},
			{ContainerID: "c_web", ContainerName: "web", Name: "qzx", Ecosystem: "Debian"},
			{ContainerID: "c_db", ContainerName: "db", Name: "postgresql-16", Ecosystem: "Debian"},
			{ContainerID: "c_cache", ContainerName: "cache", Name: "redis-tools", Ecosystem: "Debian"},
			{ContainerID: "c_runtime", ContainerName: "runtime", Name: "runc", Ecosystem: "Debian"},
			{ContainerID: "c_old", ContainerName: "old", Name: "libstopped", Ecosystem: "Debian"},
		},
		Ports: []models.ListeningSocket{
			{Protocol: "tcp", Port: 8080, Process: "haproxy", Public: true},
		},
	}
	idx := newSnapshotIndex(facts, true)
	if _, ok := idx.runningContainerPkgs["libstopped"]; ok {
		t.Fatal("stopped container package leaked into runningContainerPkgs")
	}
	for _, entry := range idx.running {
		if strings.Contains(entry, "sleepysvc") {
			t.Fatalf("inactive service leaked into running: %q", entry)
		}
	}

	cases := []struct {
		name string
		want bool
	}{
		{"nginx", true},
		{"nginx:amd64", true},
		{"  NGINX:AMD64  ", true},
		{"libssl3:arm64", true},
		{"libssl3t64:arm64", true},
		{"openssl", true},
		{"libssl", true},
		{"libsslfoo", false},
		{"xz", true},
		{"xz:amd64", true},
		{"xz-utils", true},
		{"  xz-utils  ", true},
		{"liblzma5", true},
		{"sshd", true},
		{"ssh", true},
		{"openssh-client", false},
		{"OpenSSH-Server", true},
		{"postgres", true},
		{"postgresql-16", true},
		{"postgresql-client", false},
		{"redis", true},
		{"redis-server", true},
		{"redis-tools", true},
		{"docker", false},
		{"docker.io", true},
		{"docker-ce", true},
		{"containerd", true},
		{"runc", true},
		{"dockerish", false},
		{"nginx-core", true},
		{"cryptography", true},
		{"amd64", true},
		{"prefix-libunusual-suffix", true},
		{"qzx", true},
		{"qzxq", false},
		{"libstopped", false},
		{"sleepysvc", false},
		{"top", true},
		{"haproxy", true},
		{"mariadb", true},
		{"mysql", true},
		{"git", false},
		{"", false},
		{"   ", false},
	}
	for _, tc := range cases {
		got := idx.packageRunning(tc.name)
		want := referencePackageRunning(idx, tc.name)
		if got != want {
			t.Fatalf("packageRunning(%q) = %v, reference = %v", tc.name, got, want)
		}
		if got != tc.want {
			t.Fatalf("packageRunning(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}

	for i := 0; i < 250; i++ {
		name := fmt.Sprintf("nomatch-package-%03d", i)
		got := idx.packageRunning(name)
		want := referencePackageRunning(idx, name)
		if got != want {
			t.Fatalf("packageRunning(%q) = %v, reference = %v", name, got, want)
		}
		if got {
			t.Fatalf("packageRunning(%q) = true, want false", name)
		}
	}
}

func TestPackageRunningClientToolsDoNotInheritDaemonProcesses(t *testing.T) {
	facts := models.SnapshotFacts{
		Processes: []models.ProcessInfo{
			{Comm: "sshd", Args: "-D"},
			{Comm: "postgres", Args: "-D"},
			{Comm: "redis-server", Args: "*:6379"},
			{Comm: "dockerd", Args: "--host=tcp://0.0.0.0:2375"},
		},
	}
	idx := newSnapshotIndex(facts, true)
	for _, name := range []string{"openssh-client", "postgresql-client", "postgresql-client-16", "redis-tools", "docker"} {
		got := idx.packageRunning(name)
		want := referencePackageRunning(idx, name)
		if got != want || got {
			t.Fatalf("packageRunning(%q) = %v, reference = %v, want false", name, got, want)
		}
	}
	for _, name := range []string{"openssh-server", "postgresql", "redis-server", "docker.io"} {
		if !idx.packageRunning(name) {
			t.Fatalf("packageRunning(%q) = false, want true", name)
		}
	}
	if packageServiceKeywords("openssh-client") != nil {
		t.Fatal("client package inherited daemon service keywords")
	}
}

func TestPackageRunningShortSubstringRequiresFourBytes(t *testing.T) {
	facts := models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "c1", Name: "app", Image: "app:1", State: "running"},
		}},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "app", Name: "qzxq", Ecosystem: "Debian"},
		},
	}
	idx := newSnapshotIndex(facts, true)
	for _, name := range []string{"qzx", "QZX", "qzxq", " qzxq:amd64 "} {
		got := idx.packageRunning(name)
		want := referencePackageRunning(idx, name)
		if got != want {
			t.Fatalf("packageRunning(%q) = %v, reference = %v", name, got, want)
		}
	}
	if idx.packageRunning("qzx") {
		t.Fatal("3-byte target must not substring match 4-byte container package")
	}
	if !idx.packageRunning("qzxq") {
		t.Fatal("exact container package match failed")
	}
}

func TestPackageRunningDoesNotInferOpenSSLFromTLSPort(t *testing.T) {
	idx := newSnapshotIndex(models.SnapshotFacts{
		Ports: []models.ListeningSocket{{Protocol: "tcp", Port: 443, Process: "tlsd"}},
	}, true)
	for _, name := range []string{"openssl", "libssl3", "libssl3t64:arm64"} {
		got := idx.packageRunning(name)
		want := referencePackageRunning(idx, name)
		if got != want || got {
			t.Fatalf("packageRunning(%q) = %v, reference = %v, want false", name, got, want)
		}
	}
}

func TestPackageRunningLazyIndex(t *testing.T) {
	facts := models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "c1", Name: "web", Image: "nginx:1", State: "running"},
		}},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "web", Name: "nginx", Ecosystem: "Debian"},
		},
	}
	idx := newSnapshotIndex(facts, true)
	if !idx.packageRunning("nginx") {
		t.Fatal("exact container package fast path failed")
	}
	if idx.runningIndexed {
		t.Fatal("running index built on exact fast path")
	}
	if idx.packageRunning("   ") {
		t.Fatal("blank package name matched")
	}
	if idx.runningIndexed {
		t.Fatal("running index built on blank input")
	}
	if idx.packageRunning("absent-package") {
		t.Fatal("absent package matched")
	}
	if !idx.runningIndexed {
		t.Fatal("running index not built on miss lookup")
	}
}

func BenchmarkPackageRunningMisses(b *testing.B) {
	facts := models.SnapshotFacts{}
	containers := make([]models.DockerContainer, 0, 200)
	for i := 0; i < 200; i++ {
		containers = append(containers, models.DockerContainer{
			ID:    fmt.Sprintf("c%03d", i),
			Name:  fmt.Sprintf("container-%03d", i),
			Image: fmt.Sprintf("image-%03d:latest", i),
			State: "running",
		})
		facts.Processes = append(facts.Processes, models.ProcessInfo{
			Comm: fmt.Sprintf("proc-%03d", i),
			Args: fmt.Sprintf("--worker=%03d", i),
		})
		facts.ContainerPackages = append(facts.ContainerPackages, models.ContainerPackageInfo{
			ContainerID:   fmt.Sprintf("c%03d", i),
			ContainerName: fmt.Sprintf("container-%03d", i),
			Name:          fmt.Sprintf("pkg-%03d", i),
			Ecosystem:     "Debian",
		})
	}
	facts.Docker.Containers = containers
	idx := newSnapshotIndex(facts, true)
	queries := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		queries = append(queries, fmt.Sprintf("missing-query-%03d", i))
	}
	idx.packageRunning("warmup")
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		for _, query := range queries {
			if idx.packageRunning(query) {
				b.Fatalf("unexpected match for %q", query)
			}
		}
	}
}

func TestPackageRunningColdAndWarmReferenceParity(t *testing.T) {
	cases := []struct {
		name         string
		containerPkg string
		query        string
		want         bool
	}{
		{"redis-tools with arch suffix", "redis-tools", "redis-tools:amd64", true},
		{"nginx query against nginx-common", "nginx-common", "nginx", false},
		{"nginx-common query against nginx", "nginx", "nginx-common", false},
		{"nginx-common exact", "nginx-common", "nginx-common", true},
		{"nginx exact", "nginx", "nginx", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := models.SnapshotFacts{
				Docker: models.DockerPosture{Containers: []models.DockerContainer{
					{ID: "c1", Name: "web", Image: "app:1", State: "running"},
				}},
				ContainerPackages: []models.ContainerPackageInfo{
					{ContainerID: "c1", ContainerName: "web", Name: tc.containerPkg, Ecosystem: "Debian"},
				},
			}
			cold := newSnapshotIndex(facts, true)
			gotCold := cold.packageRunning(tc.query)
			want := referencePackageRunning(cold, tc.query)
			if gotCold != want || gotCold != tc.want {
				t.Fatalf("cold packageRunning(%q) = %v, reference = %v, want %v", tc.query, gotCold, want, tc.want)
			}
			warm := newSnapshotIndex(facts, true)
			warm.ensureRunningIndex()
			gotWarm := warm.packageRunning(tc.query)
			wantWarm := referencePackageRunning(warm, tc.query)
			if gotWarm != wantWarm || gotWarm != tc.want {
				t.Fatalf("warm packageRunning(%q) = %v, reference = %v, want %v", tc.query, gotWarm, wantWarm, tc.want)
			}
			retry := cold.packageRunning(tc.query)
			if retry != gotCold {
				t.Fatalf("repeat packageRunning(%q) = %v, first = %v", tc.query, retry, gotCold)
			}
		})
	}
}

func TestPackageRunningClientColdLookupInitializesContainerIndex(t *testing.T) {
	facts := models.SnapshotFacts{
		Docker: models.DockerPosture{Containers: []models.DockerContainer{
			{ID: "c1", Name: "cache", Image: "redis:7", State: "running"},
		}},
		ContainerPackages: []models.ContainerPackageInfo{
			{ContainerID: "c1", ContainerName: "cache", Name: "redis-tools", Ecosystem: "Debian"},
		},
	}
	idx := newSnapshotIndex(facts, true)
	if !idx.packageRunning("redis-tools:amd64") {
		t.Fatal("cold client package lookup missed running container package")
	}
	if idx.runningIndexed {
		t.Fatal("client lookup built process bigram index")
	}
	if !idx.containerPkgIndexed {
		t.Fatal("client lookup did not initialize container package index")
	}
}

func TestPackageRunningNormalizedProcessParityColdAndWarm(t *testing.T) {
	cases := []struct {
		name      string
		processes []models.ProcessInfo
		query     string
		want      bool
	}{
		{"curl arch suffix", []models.ProcessInfo{{Comm: "curl", Args: "-s"}}, "curl:amd64", true},
		{"jq two bytes", []models.ProcessInfo{{Comm: "jq", Args: "."}}, "jq", true},
		{"openssh-client client guard", []models.ProcessInfo{{Comm: "sshd"}}, "openssh-client", false},
		{"redis-tools client guard", []models.ProcessInfo{{Comm: "redis-server"}}, "redis-tools:amd64", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := models.SnapshotFacts{Processes: tc.processes}
			cold := newSnapshotIndex(facts, true)
			gotCold := cold.packageRunning(tc.query)
			if want := referencePackageRunning(cold, tc.query); gotCold != want || gotCold != tc.want {
				t.Fatalf("cold packageRunning(%q) = %v, reference = %v, want %v", tc.query, gotCold, want, tc.want)
			}
			warm := newSnapshotIndex(facts, true)
			warm.ensureRunningIndex()
			gotWarm := warm.packageRunning(tc.query)
			if want := referencePackageRunning(warm, tc.query); gotWarm != want || gotWarm != tc.want {
				t.Fatalf("warm packageRunning(%q) = %v, reference = %v, want %v", tc.query, gotWarm, want, tc.want)
			}
		})
	}
}
