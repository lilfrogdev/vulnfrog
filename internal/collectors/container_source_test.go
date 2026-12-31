package collectors

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func startContainerSourceServer(t *testing.T, handler http.HandlerFunc) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vf-cs-*")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	sockPath := filepath.Join(dir, "api.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatalf("listen unix: %v", err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = os.RemoveAll(dir)
	})
	return sockPath
}

func buildTestTar(t *testing.T, entries ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for i := range entries {
		hdr := entries[i]
		if err := tw.WriteHeader(&hdr); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if hdr.Typeflag == tar.TypeReg && hdr.Size > 0 {
			if _, err := tw.Write(bytes.Repeat([]byte("x"), int(hdr.Size))); err != nil {
				t.Fatalf("tar write: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func TestNoContainerExecFallback(t *testing.T) {
	t.Parallel()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	forbidden := "docker" + "ExecCat"
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		data, err := os.ReadFile(entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		if strings.Contains(string(data), forbidden) {
			t.Errorf("%s still references %s", entry.Name(), forbidden)
		}
		if !strings.HasSuffix(entry.Name(), "_test.go") && strings.Contains(string(data), "modernc.org/sqlite") {
			t.Errorf("%s must not import sqlite", entry.Name())
		}
	}
	for _, name := range []string{"container_packages.go", "container_source.go"} {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		content := string(data)
		if strings.Contains(content, `"os/exec"`) || strings.Contains(content, `"exec"`) {
			t.Errorf("%s must not reference command execution", name)
		}
	}
}

func TestDockerCompatSourceDefaultsAndRuntime(t *testing.T) {
	t.Parallel()
	podman := NewDockerCompatSource("podman", "").(*dockerCompatSource)
	if podman.runtime != "podman" || podman.socketPath != "/run/podman/podman.sock" {
		t.Fatalf("podman defaults = %+v", podman)
	}
	docker := NewDockerCompatSource("weird", "").(*dockerCompatSource)
	if docker.runtime != "docker" || docker.socketPath != "/var/run/docker.sock" {
		t.Fatalf("docker defaults = %+v", docker)
	}
	explicit := NewDockerCompatSource("podman", "/tmp/custom.sock").(*dockerCompatSource)
	if explicit.runtime != "podman" || explicit.socketPath != "/tmp/custom.sock" {
		t.Fatalf("explicit podman = %+v", explicit)
	}
}

func TestDockerCompatRequestAllowlist(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		method  string
		path    string
		query   url.Values
		wantErr bool
	}{
		{"list", http.MethodGet, "/containers/json", nil, false},
		{"inspect", http.MethodGet, "/containers/aa1122334455/json", nil, false},
		{"dpkg archive", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/var/lib/dpkg/status"}}, false},
		{"apk archive", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/lib/apk/db/installed"}}, false},
		{"rpm sqlite archive", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/var/lib/rpm/rpmdb.sqlite"}}, false},
		{"sysimage rpm sqlite archive", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/usr/lib/sysimage/rpm/rpmdb.sqlite"}}, false},
		{"rpm ndb archive", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/var/lib/rpm/Packages.db"}}, false},
		{"sysimage rpm ndb archive", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/usr/lib/sysimage/rpm/Packages.db"}}, false},
		{"post rejected", http.MethodPost, "/containers/json", nil, true},
		{"versioned prefix rejected", http.MethodGet, "/v1.41/containers/json", nil, true},
		{"exec endpoint rejected", http.MethodGet, "/containers/aa1122334455/exec", nil, true},
		{"non-hex id rejected", http.MethodGet, "/containers/../../json", nil, true},
		{"short id rejected", http.MethodGet, "/containers/abc/json", nil, true},
		{"list query rejected", http.MethodGet, "/containers/json", url.Values{"all": {"1"}}, true},
		{"inspect query rejected", http.MethodGet, "/containers/aa1122334455/json", url.Values{"x": {"1"}}, true},
		{"archive bad path rejected", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/etc/passwd"}}, true},
		{"archive missing path rejected", http.MethodGet, "/containers/aa1122334455/archive", nil, true},
		{"archive duplicate path rejected", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/var/lib/dpkg/status", "/lib/apk/db/installed"}}, true},
		{"archive extra query rejected", http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/var/lib/dpkg/status"}, "x": {"1"}}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateDockerCompatRequest(tc.method, tc.path, tc.query)
			if tc.wantErr != (err != nil) {
				t.Fatalf("validateDockerCompatRequest(%s %s, %v) err = %v, wantErr %v", tc.method, tc.path, tc.query, err, tc.wantErr)
			}
		})
	}
}

func TestDockerCompatSourceListInspectAndArchive(t *testing.T) {
	t.Parallel()
	dpkgRaw := "Package: openssl\nStatus: install ok installed\nVersion: 3.0.11-1~deb12u2\n\n"
	apkRaw := "P:busybox\nV:1.36.1-r5\nA:x86_64\n\n"
	dpkgTar := makeSingleFileTar(t, "status", dpkgRaw)
	apkTar := makeSingleFileTar(t, "installed", apkRaw)
	imageDigest := "sha256:" + strings.Repeat("a", 64)
	configDigest := "sha256:" + strings.Repeat("b", 64)

	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		switch {
		case r.URL.Path == "/containers/json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `[{"Id":"aa1122334455","Names":["/web"],"Image":"nginx:1.25@%s","ImageID":"%s","State":"running"}]`, imageDigest, configDigest)
		case r.URL.Path == "/containers/aa1122334455/json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"Id":"aa1122334455","Name":"/web","Image":"%s","Config":{"Image":"nginx:1.25@%s","User":"nginx"},"State":{"Status":"running"}}`, configDigest, imageDigest)
		case r.URL.Path == "/containers/aa1122334455/archive":
			switch r.URL.Query().Get("path") {
			case "/var/lib/dpkg/status":
				w.Header().Set("Content-Type", "application/x-tar")
				_, _ = w.Write(dpkgTar)
			case "/lib/apk/db/installed":
				w.Header().Set("Content-Type", "application/x-tar")
				_, _ = w.Write(apkTar)
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	})

	ctx := context.Background()
	source := NewDockerCompatSource("podman", sockPath)

	identities, err := source.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(identities) != 1 {
		t.Fatalf("List len = %d, want 1", len(identities))
	}
	if identities[0].ID != "aa1122334455" || identities[0].Name != "web" || identities[0].State != "running" {
		t.Fatalf("unexpected identity: %+v", identities[0])
	}
	if identities[0].ImageID != configDigest || identities[0].ImageDigest != imageDigest {
		t.Fatalf("digests not distinct: ImageID=%q ImageDigest=%q", identities[0].ImageID, identities[0].ImageDigest)
	}

	metadata, err := source.Inspect(ctx, "aa1122334455")
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	ctr := metadata.Container
	if ctr.ImageID != configDigest || ctr.ImageDigest != imageDigest {
		t.Fatalf("Inspect digests = ImageID %q ImageDigest %q, want %q / %q", ctr.ImageID, ctr.ImageDigest, configDigest, imageDigest)
	}
	if ctr.Name != "web" || ctr.Image != "nginx:1.25@"+imageDigest {
		t.Fatalf("unexpected inspect container: %+v", ctr)
	}

	if _, err := source.Inspect(ctx, "../bad"); err == nil {
		t.Fatal("Inspect accepted invalid container id")
	}

	gotDpkg, err := source.ReadPackageDB(ctx, "aa1122334455", PackageDBKindDpkg)
	if err != nil || string(gotDpkg) != dpkgRaw {
		t.Fatalf("ReadPackageDB dpkg = %q, %v", gotDpkg, err)
	}
	gotApk, err := source.ReadPackageDB(ctx, "aa1122334455", PackageDBKindApk)
	if err != nil || string(gotApk) != apkRaw {
		t.Fatalf("ReadPackageDB apk = %q, %v", gotApk, err)
	}
}

func TestDockerCompatSourceListCapsContainers(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	b.WriteByte('[')
	for i := range 205 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"Id":"%012x","Image":"img","State":"running"}`, i+1)
	}
	b.WriteByte(']')
	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(b.String()))
	})
	identities, err := NewDockerCompatSource("docker", sockPath).List(context.Background())
	if got := statusOf(t, err); got != models.CollectorStatusPartial || !isTruncatedError(err) {
		t.Fatalf("List status = %q truncated=%v err=%v, want partial truncated", got, isTruncatedError(err), err)
	}
	if len(identities) != maxDockerContainers {
		t.Fatalf("List len = %d, want %d", len(identities), maxDockerContainers)
	}
}

func TestDockerCompatSourceRejectsNonJSONContentTypes(t *testing.T) {
	t.Parallel()
	for _, contentType := range []string{"text/plain", "application/octet-stream", "text/html"} {
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", contentType)
			_, _ = w.Write([]byte(`[{"Id":"aa1122334455","Image":"img","State":"running"}]`))
		})
		source := NewDockerCompatSource("docker", sockPath)
		if _, err := source.List(context.Background()); err == nil || !strings.Contains(err.Error(), "unexpected content type") {
			t.Errorf("List content type %q err = %v, want unexpected content type", contentType, err)
		}
		if _, err := source.Inspect(context.Background(), "aa1122334455"); err == nil || !strings.Contains(err.Error(), "unexpected content type") {
			t.Errorf("Inspect content type %q err = %v, want unexpected content type", contentType, err)
		}
	}
}

func TestDockerCompatSourceRejectsRedirects(t *testing.T) {
	t.Parallel()
	var followed atomic.Int32
	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/containers/json" {
			http.Redirect(w, r, "/containers/aa1122334455/json", http.StatusFound)
			return
		}
		followed.Add(1)
		w.WriteHeader(http.StatusOK)
	})
	_, err := NewDockerCompatSource("docker", sockPath).List(context.Background())
	if err == nil {
		t.Fatal("List followed or accepted redirect")
	}
	if followed.Load() != 0 {
		t.Fatalf("redirect target was requested %d time(s)", followed.Load())
	}
}

func TestDockerCompatSourceRPM(t *testing.T) {
	t.Parallel()
	ctr := models.DockerContainer{ID: "aa1122334455", State: "running", Name: "web", Image: "fedora", ImageDigest: "sha256:digest"}
	posture := models.DockerPosture{Available: true, Containers: []models.DockerContainer{ctr}}
	sourceFor := func(t *testing.T, dbPath string, data []byte) ContainerSource {
		t.Helper()
		archive := makeSingleFileTar(t, filepath.Base(dbPath), string(data))
		sock := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodGet || r.URL.Path != "/containers/"+ctr.ID+"/archive" {
				t.Errorf("unexpected request: %s %s", r.Method, r.URL)
				http.Error(w, "unexpected request", http.StatusForbidden)
				return
			}
			if r.URL.Query().Get("path") != dbPath {
				http.Error(w, "no such file", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(archive)
		})
		return NewDockerCompatSource("docker", sock)
	}
	for _, dbPath := range []string{"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite", "/var/lib/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages.db"} {
		t.Run(dbPath, func(t *testing.T) {
			data := rpmFixture(t, dbPath)
			source := sourceFor(t, dbPath, data)
			raw, err := source.ReadPackageDB(t.Context(), ctr.ID, PackageDBKindRpm)
			if err != nil || !bytes.Equal(data, raw) {
				t.Fatalf("read %d of %d bytes: %v", len(raw), len(data), err)
			}
			packages, err := collectContainerPackagesWithSource(t.Context(), posture, source)
			want := models.ContainerPackageInfo{ContainerID: ctr.ID, ContainerName: ctr.Name, Image: ctr.Image, ImageDigest: ctr.ImageDigest,
				Name: "OpenSSL-libs", Version: "1:3.0.7-24.el9", Arch: "x86_64", Manager: "rpm", Ecosystem: "Red Hat"}
			if err != nil || len(packages) != 2 || packages[0] != want {
				t.Fatalf("packages=%+v err=%v, want first row %+v", packages, err, want)
			}
			if !containerMountsPackageDB([]string{"/data:" + filepath.Dir(dbPath) + ":ro"}) {
				t.Fatal("mounted RPM database eligible for deduplication")
			}
		})
	}
	t.Run("truncated binary", func(t *testing.T) {
		data := make([]byte, maxContainerPackageBytes+1)
		copy(data, rpmFixture(t, "rpmdb.sqlite"))
		copy(data[10000:], "\n\nbinary")
		source := sourceFor(t, "/var/lib/rpm/rpmdb.sqlite", data)
		raw, err := source.ReadPackageDB(t.Context(), ctr.ID, PackageDBKindRpm)
		if !errors.Is(err, errContainerPackageDBTruncated) || !bytes.Equal(raw, data[:maxContainerPackageBytes]) {
			t.Fatalf("binary prefix changed, length=%d err=%v", len(raw), err)
		}
		packages, err := collectContainerPackagesWithSource(t.Context(), posture, source)
		if len(packages) != 2 || statusOf(t, err) != models.CollectorStatusPartial || !isTruncatedError(err) {
			t.Fatalf("truncated database: packages=%+v err=%v", packages, err)
		}
	})
	t.Run("corrupt", func(t *testing.T) {
		source := sourceFor(t, "/var/lib/rpm/Packages.db", []byte("RpmP"))
		packages, err := collectContainerPackagesWithSource(t.Context(), posture, source)
		if len(packages) != 0 || statusOf(t, err) != models.CollectorStatusUnavailable {
			t.Fatalf("corrupt database: packages=%+v err=%v", packages, err)
		}
	})
}

func TestContainerMountsPackageDBAncestors(t *testing.T) {
	t.Parallel()
	for _, mount := range []string{
		"/host/data:/var/lib:ro",
		"/host/sys:/usr/lib/sysimage:ro",
		"/host/var:/var",
		"/host/root:/:ro",
		"/host/usrlib:/usr/lib:ro",
		"/host/dpkg:/var/lib/dpkg:ro",
		"/host/status:/var/lib/dpkg/status:ro",
		"/host/apk:/lib/apk/db:ro",
		"/host/apk2:/usr/lib/apk:ro",
		"/host/rpm:/var/lib/rpm:ro",
		"/host/sysrpm:/usr/lib/sysimage/rpm:ro",
		"bare:/var/lib/rpm",
		"/var/lib/rpm",
	} {
		if !containerMountsPackageDB([]string{mount}) {
			t.Errorf("mount %q not detected as package DB mount", mount)
		}
	}
	for _, mount := range []string{
		"/host/app:/app:ro",
		"/host/data:/data",
		"/host/bin:/usr/bin:ro",
		"/host/other:/var/lib/other:ro",
		"",
	} {
		if containerMountsPackageDB([]string{mount}) {
			t.Errorf("unrelated mount %q rejected for deduplication", mount)
		}
	}
}

func TestReadOnlyImageDedupeRespectsAncestorMounts(t *testing.T) {
	t.Parallel()
	run := func(mounts []string) int {
		ctrs := []models.DockerContainer{
			{ID: "aa1122334455", Name: "web-a", State: "running", Image: "img", ImageID: "sha256:same", ReadOnlyRootfs: true, Mounts: mounts},
			{ID: "bb1122334455", Name: "web-b", State: "running", Image: "img", ImageID: "sha256:same", ReadOnlyRootfs: true, Mounts: mounts},
		}
		source := &fakeContainerSource{readFn: func(_ context.Context, _ string, kind PackageDBKind) ([]byte, error) {
			if kind == PackageDBKindDpkg {
				return []byte("Package: openssl\nStatus: install ok installed\nVersion: 1.0\nArchitecture: amd64\n\n"), nil
			}
			return nil, errContainerFileNotFound
		}}
		_, err := collectContainerPackagesWithSource(context.Background(), models.DockerPosture{Available: true, Containers: ctrs}, source)
		if err != nil {
			t.Fatalf("collect with mounts %v: %v", mounts, err)
		}
		source.mu.Lock()
		defer source.mu.Unlock()
		return len(source.calls)
	}
	if got := run([]string{"/host/app:/app:ro"}); got != 1 {
		t.Fatalf("unrelated mount dedupe reads = %d, want 1", got)
	}
	for _, mount := range []string{"/host/data:/var/lib:ro", "/host/sys:/usr/lib/sysimage:ro", "/host/root:/:ro"} {
		if got := run([]string{mount}); got != 2 {
			t.Fatalf("ancestor mount %q dedupe reads = %d, want 2", mount, got)
		}
	}
}

func TestDockerCompatSourceMissingRPMAndUnknownKind(t *testing.T) {
	var requests atomic.Int32
	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.Error(w, "no such file", http.StatusNotFound)
	})
	source := NewDockerCompatSource("docker", sockPath)
	_, err := source.ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindRpm)
	if !errors.Is(err, errContainerFileNotFound) || requests.Load() != 4 {
		t.Fatalf("missing RPM: requests=%d err=%v", requests.Load(), err)
	}
	requests.Store(0)
	_, err = source.ReadPackageDB(context.Background(), "aa1122334455", PackageDBKind("rpmdb"))
	if got := statusOf(t, err); got != models.CollectorStatusUnsupported {
		t.Fatalf("unknown kind status = %q, want unsupported", got)
	}
	if requests.Load() != 0 {
		t.Fatalf("unknown kind made %d HTTP request(s)", requests.Load())
	}
}

func TestContainerRPMRowAndByteLimits(t *testing.T) {
	ctr := models.DockerContainer{ID: "aa1122334455", Name: "<api>", Image: "fedora", ImageDigest: "sha256:digest"}
	data := rpmFixture(t, "Packages.db")
	first, capped, malformed := parseContainerRPM(data, ctr, 1, maxContainerPackagesJSONBytes)
	if malformed || !capped || len(first) != 1 {
		t.Fatalf("row limit: capped=%t malformed=%t packages=%+v", capped, malformed, first)
	}
	raw, err := json.Marshal(first)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ limit, want int }{{len(raw) - 1, 0}, {len(raw), 1}} {
		got, capped, malformed := parseContainerRPM(data, ctr, 2, tc.limit)
		if malformed || !capped || len(got) != tc.want {
			t.Fatalf("byte limit %d: capped=%t malformed=%t packages=%+v", tc.limit, capped, malformed, got)
		}
	}
}

func TestReadArchiveRegularFileSafeRejectsUnsafeEntries(t *testing.T) {
	t.Parallel()
	reg := func(name string, size int64) tar.Header {
		return tar.Header{Name: name, Mode: 0o644, Size: size, Typeflag: tar.TypeReg}
	}
	cases := []struct {
		name    string
		tar     func(t *testing.T) []byte
		wantErr string
	}{
		{
			name: "symlink",
			tar: func(t *testing.T) []byte {
				return buildTestTar(t, tar.Header{Name: "status", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"})
			},
			wantErr: "symlink",
		},
		{
			name: "hardlink",
			tar: func(t *testing.T) []byte {
				return buildTestTar(t, tar.Header{Name: "status", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"})
			},
			wantErr: "hardlink",
		},
		{
			name: "device",
			tar: func(t *testing.T) []byte {
				return buildTestTar(t, tar.Header{Name: "nulldev", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3})
			},
			wantErr: "type",
		},
		{
			name: "traversal",
			tar: func(t *testing.T) []byte {
				return buildTestTar(t, tar.Header{Name: "../status", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			},
			wantErr: "traversal",
		},
		{
			name: "absolute",
			tar: func(t *testing.T) []byte {
				return buildTestTar(t, tar.Header{Name: "/etc/passwd", Mode: 0o644, Size: 1, Typeflag: tar.TypeReg})
			},
			wantErr: "rejected",
		},
		{
			name: "directory only",
			tar: func(t *testing.T) []byte {
				return buildTestTar(t, tar.Header{Name: "status", Typeflag: tar.TypeDir, Mode: 0o755})
			},
			wantErr: "no regular file",
		},
		{
			name: "truncated body",
			tar: func(t *testing.T) []byte {
				data := buildTestTar(t, reg("status", 128))
				return data[:512+64]
			},
			wantErr: "read package archive",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readArchiveRegularFileSafe(bytes.NewReader(tc.tar(t)), "status")
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}

	t.Run("oversized truncated", func(t *testing.T) {
		data := buildTestTar(t, reg("status", int64(maxContainerPackageBytes)+128))
		raw, truncated, err := readArchiveRegularFileSafe(bytes.NewReader(data), "status")
		if err != nil {
			t.Fatalf("oversized read: %v", err)
		}
		if !truncated || len(raw) != maxContainerPackageBytes {
			t.Fatalf("truncated=%v len=%d, want true/%d", truncated, len(raw), maxContainerPackageBytes)
		}
	})
}

func TestReadArchiveRegularFileSafeRejectsUnexpectedEntries(t *testing.T) {
	t.Parallel()
	reg := func(name string) tar.Header {
		return tar.Header{Name: name, Mode: 0o644, Size: 1, Typeflag: tar.TypeReg}
	}
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"wrong basename", buildTestTar(t, reg("installed")), "unexpected archive entry"},
		{"multiple regular files", buildTestTar(t, reg("status"), reg("extra")), "multiple regular files"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := readArchiveRegularFileSafe(bytes.NewReader(tc.data), "status")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
	if _, _, err := readArchiveRegularFileSafe(bytes.NewReader(buildTestTar(t, reg("installed"))), "installed"); err != nil {
		t.Fatalf("matching basename rejected: %v", err)
	}
}

func TestDockerCompatSourceArchiveHTTPFailures(t *testing.T) {
	t.Parallel()
	t.Run("missing file", func(t *testing.T) {
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Could not find the file /var/lib/dpkg/status in container aa1122334455"}`))
		})
		_, err := NewDockerCompatSource("docker", sockPath).ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindDpkg)
		if !errors.Is(err, errContainerFileNotFound) {
			t.Fatalf("err = %v, want errContainerFileNotFound", err)
		}
	})
	t.Run("no such container not treated as missing file", func(t *testing.T) {
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such container: aa1122334455"}`))
		})
		_, err := NewDockerCompatSource("docker", sockPath).ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindDpkg)
		if err == nil || errors.Is(err, errContainerFileNotFound) {
			t.Fatalf("err = %v, must not be missing-file sentinel", err)
		}
	})
	t.Run("unexpected response type", func(t *testing.T) {
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"unexpected":true}`))
		})
		_, err := NewDockerCompatSource("docker", sockPath).ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindDpkg)
		if err == nil || !strings.Contains(err.Error(), "unexpected content type") {
			t.Fatalf("err = %v, want unexpected content type", err)
		}
	})
	t.Run("wrong archive entry name", func(t *testing.T) {
		tarData := makeSingleFileTar(t, "installed", "P:busybox\nV:1\n\n")
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarData)
		})
		_, err := NewDockerCompatSource("docker", sockPath).ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindDpkg)
		if err == nil || !strings.Contains(err.Error(), "unexpected archive entry") {
			t.Fatalf("err = %v, want unexpected archive entry", err)
		}
	})
	t.Run("oversized archive reports truncation", func(t *testing.T) {
		stanza := "Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n"
		content := stanza + strings.Repeat("junk\n", (maxContainerPackageBytes/5)+1000)
		tarData := makeSingleFileTar(t, "status", content)
		sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarData)
		})
		raw, err := NewDockerCompatSource("docker", sockPath).ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindDpkg)
		if !errors.Is(err, errContainerPackageDBTruncated) {
			t.Fatalf("err = %v, want errContainerPackageDBTruncated", err)
		}
		if string(raw) != strings.TrimSuffix(stanza, "\n\n") {
			t.Fatalf("truncated raw = %q, want stanza trimmed to boundary", raw)
		}
	})
}

type fakeContainerSource struct {
	mu     sync.Mutex
	listFn func(context.Context) ([]ContainerIdentity, error)
	readFn func(context.Context, string, PackageDBKind) ([]byte, error)
	calls  []PackageDBKind
}

func (f *fakeContainerSource) List(ctx context.Context) ([]ContainerIdentity, error) {
	if f.listFn != nil {
		return f.listFn(ctx)
	}
	return nil, nil
}

func (f *fakeContainerSource) Inspect(context.Context, string) (ContainerMetadata, error) {
	return ContainerMetadata{}, errors.New("not implemented")
}

func (f *fakeContainerSource) ReadPackageDB(ctx context.Context, id string, kind PackageDBKind) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, kind)
	f.mu.Unlock()
	if f.readFn == nil {
		return nil, errContainerFileNotFound
	}
	return f.readFn(ctx, id, kind)
}

func TestCollectContainerPackagesUsesSourceAndPropagatesDigest(t *testing.T) {
	t.Parallel()
	posture := models.DockerPosture{
		Available: true,
		Containers: []models.DockerContainer{{
			ID: "aa1122334455", Name: "api", State: "running", Image: "alpine:3.20",
			ImageID: "sha256:config", ImageDigest: "sha256:digest",
		}},
	}
	source := &fakeContainerSource{readFn: func(_ context.Context, _ string, kind PackageDBKind) ([]byte, error) {
		if kind == PackageDBKindDpkg {
			return nil, errContainerFileNotFound
		}
		return []byte("P:busybox\nV:1.36.1-r5\nA:x86_64\n\n"), nil
	}}
	packages, err := collectContainerPackagesWithSource(context.Background(), posture, source)
	if err != nil {
		t.Fatalf("collectContainerPackagesWithSource: %v", err)
	}
	if len(source.calls) != 2 || source.calls[0] != PackageDBKindDpkg || source.calls[1] != PackageDBKindApk {
		t.Fatalf("calls = %v, want dpkg then apk", source.calls)
	}
	if len(packages) != 1 || packages[0].Name != "busybox" || packages[0].ImageDigest != "sha256:digest" {
		t.Fatalf("packages = %+v, want busybox with propagated image digest", packages)
	}

	failing := &fakeContainerSource{readFn: func(context.Context, string, PackageDBKind) ([]byte, error) {
		return nil, errors.New("boom")
	}}
	_, err = collectContainerPackagesWithSource(context.Background(), posture, failing)
	if got := statusOf(t, err); got != models.CollectorStatusUnavailable {
		t.Fatalf("failing source status = %q, want unavailable", got)
	}
	if len(failing.calls) != 1 {
		t.Fatalf("failing source calls = %v, want single attempt without fallback", failing.calls)
	}

	truncated := &fakeContainerSource{readFn: func(context.Context, string, PackageDBKind) ([]byte, error) {
		return []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n"), errContainerPackageDBTruncated
	}}
	packages, err = collectContainerPackagesWithSource(context.Background(), posture, truncated)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("truncated source status = %q, want partial", got)
	}
	if !isTruncatedError(err) {
		t.Fatal("truncated source error must report truncation")
	}
	if len(packages) != 1 || packages[0].Name != "openssl" {
		t.Fatalf("truncated packages = %+v, want openssl preserved", packages)
	}
}

func TestCollectContainerPackagesUnsupportedAndMixedInventories(t *testing.T) {
	t.Parallel()
	running := func(id string) models.DockerContainer {
		return models.DockerContainer{ID: id, Name: id, State: "running", Image: "img"}
	}
	allMissing := &fakeContainerSource{readFn: func(context.Context, string, PackageDBKind) ([]byte, error) {
		return nil, errContainerFileNotFound
	}}
	packages, err := collectContainerPackagesWithSource(context.Background(), models.DockerPosture{
		Available: true, Containers: []models.DockerContainer{running("aa1122334455")},
	}, allMissing)
	if got := statusOf(t, err); got != models.CollectorStatusUnsupported {
		t.Fatalf("all missing status = %q, want unsupported (err=%v)", got, err)
	}
	if len(packages) != 0 {
		t.Fatalf("all missing packages = %+v, want empty", packages)
	}
	if len(allMissing.calls) != 3 || allMissing.calls[2] != PackageDBKindRpm {
		t.Fatalf("database probes = %v, want RPM last", allMissing.calls)
	}
	unsupported := &fakeContainerSource{readFn: func(_ context.Context, _ string, kind PackageDBKind) ([]byte, error) {
		if kind == PackageDBKindRpm {
			return nil, statusError(models.CollectorStatusUnsupported, errors.New("unsupported source"))
		}
		return nil, errContainerFileNotFound
	}}
	_, err = collectContainerPackagesWithSource(context.Background(), models.DockerPosture{
		Available: true, Containers: []models.DockerContainer{running("aa1122334455")},
	}, unsupported)
	if got := statusOf(t, err); got != models.CollectorStatusUnsupported {
		t.Fatalf("unsupported source status = %q, err=%v", got, err)
	}

	mixed := &fakeContainerSource{readFn: func(_ context.Context, id string, kind PackageDBKind) ([]byte, error) {
		if id == "aa1122334455" && kind == PackageDBKindDpkg {
			return []byte("Package: openssl\nStatus: install ok installed\nVersion: 3.0\n\n"), nil
		}
		return nil, errContainerFileNotFound
	}}
	packages, err = collectContainerPackagesWithSource(context.Background(), models.DockerPosture{
		Available: true, Containers: []models.DockerContainer{running("aa1122334455"), running("bb1122334455")},
	}, mixed)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("mixed status = %q, want partial (err=%v)", got, err)
	}
	if len(packages) != 1 || packages[0].Name != "openssl" {
		t.Fatalf("mixed packages = %+v, want openssl preserved", packages)
	}
}

func TestDockerCompatRequestAllowlistIncludesPreload(t *testing.T) {
	err := validateDockerCompatRequest(http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/etc/ld.so.preload"}})
	if err != nil {
		t.Fatalf("preload archive path rejected: %v", err)
	}
	err = validateDockerCompatRequest(http.MethodGet, "/containers/aa1122334455/archive", url.Values{"path": {"/etc/ld.so.preload2"}})
	if err == nil {
		t.Fatal("non-exact preload archive path accepted")
	}
}

func TestIsArchiveMissingSpecificPathBody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want bool
	}{
		{"path specific", `{"message":"Could not find the file /etc/ld.so.preload in container abc"}`, true},
		{"base name specific", `{"message":"no such file ld.so.preload"}`, true},
		{"stat missing phrase", `stat /etc/ld.so.preload: No such file or directory`, true},
		{"lstat missing phrase", `{"message":"lstat /etc/ld.so.preload: no such file or directory"}`, true},
		{"not found in container", `{"message":"/etc/ld.so.preload not found in container abc"}`, true},
		{"stat permission denied rejected", `stat /etc/ld.so.preload: permission denied`, false},
		{"uppercase path rejected", `{"message":"Could not find the file /etc/LD.SO.PRELOAD in container abc"}`, false},
		{"other absolute path rejected", `{"message":"Could not find the file /tmp/ld.so.preload in container abc"}`, false},
		{"other absolute path alongside target rejected", `{"message":"Could not find the file /tmp/ld.so.preload or /etc/ld.so.preload in container abc"}`, false},
		{"decoupled missing other file with target path", `{"message":"open /etc/other: no such file or directory; requested /etc/ld.so.preload"}`, false},
		{"decoupled missing other basename with target basename", `{"message":"Could not find the file other.so in container abc; note ld.so.preload"}`, false},
		{"decoupled stat missing socket while checking target", `stat /var/run/docker.sock: no such file or directory while checking /etc/ld.so.preload`, false},
		{"decoupled no such file other basename", `{"message":"no such file other.so (requested ld.so.preload)"}`, false},
		{"no such filesystem rejected", `stat /etc/ld.so.preload: no such filesystem`, false},
		{"trailing other file after no such file rejected", `requested /etc/ld.so.preload: no such file other.so`, false},
		{"semicolon absolute path rejected", `{"message":"Could not find the file /etc/ld.so.preload;/tmp/other"}`, false},
		{"in containerd metadata rejected pattern A", `{"message":"Could not find the file /etc/ld.so.preload in containerd metadata"}`, false},
		{"in containerd metadata rejected pattern B", `{"message":"/etc/ld.so.preload not found in containerd metadata"}`, false},
		{"in containerd metadata rejected pattern D", `{"message":"no such file /etc/ld.so.preload in containerd metadata"}`, false},
		{"unicode nbsp extra token rejected", "{\"message\":\"Could not find the file /etc/ld.so.preload in container abc\u00a0metadata\"}", false},
		{"formfeed extra token rejected", "{\"message\":\"Could not find the file /etc/ld.so.preload in container abc\fmetadata\"}", false},
		{"prefixed basename rejected", `{"message":"no such file xld.so.preload"}`, false},
		{"no such container rejected", `{"message":"No such container: /etc/ld.so.preload"}`, false},
		{"wrong path same phrase", `{"message":"Could not find the file /etc/other.conf in container abc"}`, false},
		{"prefixed path rejected", `{"message":"Could not find the file /etc/ld.so.preload.disabled in container abc"}`, false},
		{"generic 404", `{"message":"Not Found"}`, false},
		{"phrase without path", `{"message":"No such file or directory"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isArchiveMissingSpecificPathBody([]byte(tc.body), "/etc/ld.so.preload"); got != tc.want {
				t.Fatalf("isArchiveMissingSpecificPathBody(%q) = %v, want %v", tc.body, got, tc.want)
			}
		})
	}
}

func buildPreloadTar(t *testing.T, entries ...struct {
	name     string
	typeflag byte
	content  string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, entry := range entries {
		hdr := &tar.Header{Name: entry.name, Mode: 0o644, Typeflag: entry.typeflag}
		if entry.typeflag == tar.TypeReg || entry.typeflag == tar.TypeRegA {
			hdr.Size = int64(len(entry.content))
		}
		if entry.typeflag == tar.TypeSymlink || entry.typeflag == tar.TypeLink {
			hdr.Linkname = "/etc/passwd"
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if hdr.Size > 0 {
			if _, err := tw.Write([]byte(entry.content)); err != nil {
				t.Fatalf("tar write: %v", err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("tar close: %v", err)
	}
	return buf.Bytes()
}

func TestReadArchiveRegularFileCapped(t *testing.T) {
	t.Run("small file exact bytes", func(t *testing.T) {
		data := buildPreloadTar(t, struct {
			name     string
			typeflag byte
			content  string
		}{"etc/ld.so.preload", tar.TypeReg, "LD_PRELOAD=/tmp/evil.so\n"})
		got, truncated, err := readArchiveRegularFileCapped(bytes.NewReader(data), "ld.so.preload", maxContainerPreloadBytes, maxContainerPreloadTarBytes)
		if err != nil || truncated || string(got) != "LD_PRELOAD=/tmp/evil.so\n" {
			t.Fatalf("read = %q truncated=%v err=%v", got, truncated, err)
		}
	})

	t.Run("zero byte file accepted", func(t *testing.T) {
		data := buildPreloadTar(t, struct {
			name     string
			typeflag byte
			content  string
		}{"etc/ld.so.preload", tar.TypeReg, ""})
		got, truncated, err := readArchiveRegularFileCapped(bytes.NewReader(data), "ld.so.preload", maxContainerPreloadBytes, maxContainerPreloadTarBytes)
		if err != nil || truncated || len(got) != 0 {
			t.Fatalf("read = len:%d truncated=%v err=%v, want empty present", len(got), truncated, err)
		}
	})

	t.Run("oversized returns verified prefix", func(t *testing.T) {
		content := strings.Repeat("x", maxContainerPreloadBytes+1024)
		data := buildPreloadTar(t, struct {
			name     string
			typeflag byte
			content  string
		}{"etc/ld.so.preload", tar.TypeReg, content})
		got, truncated, err := readArchiveRegularFileCapped(bytes.NewReader(data), "ld.so.preload", maxContainerPreloadBytes, maxContainerPreloadTarBytes)
		if err != nil || !truncated || len(got) != maxContainerPreloadBytes {
			t.Fatalf("read len=%d truncated=%v err=%v, want %d truncated", len(got), truncated, err, maxContainerPreloadBytes)
		}
	})

	t.Run("short oversized prefix rejected", func(t *testing.T) {
		content := strings.Repeat("x", maxContainerPreloadBytes+1024)
		data := buildPreloadTar(t, struct {
			name     string
			typeflag byte
			content  string
		}{"etc/ld.so.preload", tar.TypeReg, content})
		short := data[:512+4096]
		if _, _, err := readArchiveRegularFileCapped(bytes.NewReader(short), "ld.so.preload", maxContainerPreloadBytes, maxContainerPreloadTarBytes); err == nil {
			t.Fatal("short oversized prefix accepted")
		}
	})

	t.Run("truncated small file rejected", func(t *testing.T) {
		data := buildPreloadTar(t, struct {
			name     string
			typeflag byte
			content  string
		}{"etc/ld.so.preload", tar.TypeReg, "hello world"})
		short := data[:512+3]
		if _, _, err := readArchiveRegularFileCapped(bytes.NewReader(short), "ld.so.preload", maxContainerPreloadBytes, maxContainerPreloadTarBytes); err == nil {
			t.Fatal("truncated small file accepted")
		}
	})

	t.Run("rejects unsafe and unexpected entries", func(t *testing.T) {
		makeTar := func(name string, typeflag byte) []byte {
			return buildPreloadTar(t, struct {
				name     string
				typeflag byte
				content  string
			}{name, typeflag, "x"})
		}
		cases := []struct {
			name string
			data []byte
			want string
		}{
			{"symlink", makeTar("etc/ld.so.preload", tar.TypeSymlink), "symlink"},
			{"hardlink", makeTar("etc/ld.so.preload", tar.TypeLink), "hardlink"},
			{"fifo", makeTar("etc/ld.so.preload", tar.TypeFifo), "type"},
			{"device", makeTar("etc/ld.so.preload", tar.TypeChar), "type"},
			{"traversal", makeTar("../etc/ld.so.preload", tar.TypeReg), "traversal"},
			{"absolute", makeTar("/etc/ld.so.preload", tar.TypeReg), "rejected"},
			{"wrong basename", makeTar("etc/other", tar.TypeReg), "unexpected archive entry"},
			{
				"too many entries",
				buildPreloadTar(t, func() []struct {
					name     string
					typeflag byte
					content  string
				} {
					entries := make([]struct {
						name     string
						typeflag byte
						content  string
					}, 17)
					for i := range entries {
						entries[i] = struct {
							name     string
							typeflag byte
							content  string
						}{fmt.Sprintf("d%d", i), tar.TypeDir, ""}
					}
					return entries
				}()...),
				"too many entries",
			},
			{
				"multiple regular files",
				buildPreloadTar(t,
					struct {
						name     string
						typeflag byte
						content  string
					}{"etc/ld.so.preload", tar.TypeReg, "a"},
					struct {
						name     string
						typeflag byte
						content  string
					}{"etc/other", tar.TypeReg, "b"},
				),
				"multiple regular files",
			},
			{
				"trailing invalid member",
				buildPreloadTar(t,
					struct {
						name     string
						typeflag byte
						content  string
					}{"etc/ld.so.preload", tar.TypeReg, "ok"},
					struct {
						name     string
						typeflag byte
						content  string
					}{"etc/link", tar.TypeSymlink, ""},
				),
				"symlink",
			},
			{
				"no regular file",
				buildPreloadTar(t, struct {
					name     string
					typeflag byte
					content  string
				}{"etc", tar.TypeDir, ""}),
				"no regular file",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, err := readArchiveRegularFileCapped(bytes.NewReader(tc.data), "ld.so.preload", maxContainerPreloadBytes, maxContainerPreloadTarBytes); err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want substring %q", err, tc.want)
				}
			})
		}
	})
}

func TestReadContainerPreloadStates(t *testing.T) {
	run := func(t *testing.T, handler http.HandlerFunc, id string) ContainerPreloadResult {
		t.Helper()
		sockPath := startContainerSourceServer(t, handler)
		source := NewDockerCompatSource("docker", sockPath).(*dockerCompatSource)
		result := source.ReadContainerPreload(context.Background(), id)
		if result.Observation == nil {
			t.Fatal("missing observation")
		}
		if err := models.ValidateObservation(*result.Observation); err != nil {
			t.Fatalf("invalid observation %+v: %v", result.Observation, err)
		}
		if result.Observation.ObservedAt == nil || result.Observation.ObservedAt.IsZero() {
			t.Fatalf("observation missing observed_at: %+v", result.Observation)
		}
		return result
	}

	t.Run("empty file present", func(t *testing.T) {
		tarData := makeSingleFileTar(t, "ld.so.preload", "")
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("path") != "/etc/ld.so.preload" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarData)
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStatePresent || result.Truncated || result.SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
			t.Fatalf("result = %+v, want present empty sha", result)
		}
	})

	t.Run("content hashed", func(t *testing.T) {
		tarData := makeSingleFileTar(t, "ld.so.preload", "LD_PRELOAD=/evil.so\n")
		sum := sha256.Sum256([]byte("LD_PRELOAD=/evil.so\n"))
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarData)
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStatePresent || result.SHA256 != hex.EncodeToString(sum[:]) {
			t.Fatalf("result = %+v, want present with sha %s", result, hex.EncodeToString(sum[:]))
		}
	})

	t.Run("oversized truncated present", func(t *testing.T) {
		tarData := makeSingleFileTar(t, "ld.so.preload", strings.Repeat("x", maxContainerPreloadBytes+512))
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarData)
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStatePresent || !result.Truncated || result.SHA256 != "" ||
			result.Observation.Detail != "exceeds_8kib_cap_prefix_verified" {
			t.Fatalf("result = %+v, want present truncated with verified prefix detail", result)
		}
	})

	t.Run("path specific missing absent", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Could not find the file /etc/ld.so.preload in container aa1122334455"}`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateAbsent || result.Observation.Reason != "" || result.SHA256 != "" || result.Truncated {
			t.Fatalf("result = %+v, want absent", result)
		}
	})

	t.Run("standalone basename missing absent", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"no such file ld.so.preload"}`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateAbsent || result.Observation.Reason != "" {
			t.Fatalf("result = %+v, want absent", result)
		}
	})

	t.Run("other path in 404 partial", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Could not find the file /tmp/ld.so.preload in container aa1122334455"}`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("stat permission denied 404 partial", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`stat /etc/ld.so.preload: permission denied`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("uppercase path 404 partial", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Could not find the file /etc/LD.SO.PRELOAD in container aa1122334455"}`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("404 read error partial", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.NotFound(w, r)
				return
			}
			conn, _, err := hijacker.Hijack()
			if err != nil {
				return
			}
			body := `{"message":"Could not find the file /etc/ld.so.preload"}`
			fmt.Fprintf(conn, "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(body)+64, body)
			_ = conn.Close()
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("oversized 404 body partial", func(t *testing.T) {
		body := `{"message":"Could not find the file /etc/ld.so.preload in container aa1122334455"}` +
			strings.Repeat(" ", maxContainerPreloadErrorBodyBytes)
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(body))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("generic 404 partial", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"Not Found"}`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("no such container partial even with path", func(t *testing.T) {
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"No such container: /etc/ld.so.preload"}`))
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("symlink archive partial", func(t *testing.T) {
		tarData := buildPreloadTar(t, struct {
			name     string
			typeflag byte
			content  string
		}{"etc/ld.so.preload", tar.TypeSymlink, ""})
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-tar")
			_, _ = w.Write(tarData)
		}, "aa1122334455")
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})

	t.Run("invalid id partial without request", func(t *testing.T) {
		var requests atomic.Int32
		result := run(t, func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			http.NotFound(w, r)
		}, "../bad")
		if requests.Load() != 0 {
			t.Fatalf("invalid id made %d request(s)", requests.Load())
		}
		if result.Observation.State != models.ObservationStateUnknown || result.Observation.Reason != models.ObservationReasonPartial {
			t.Fatalf("result = %+v, want unknown/partial", result)
		}
	})
}

func TestCollectDockerPreloadCheckViaSocket(t *testing.T) {
	fullA := strings.Repeat("a", 64)
	fullB := strings.Repeat("b", 64)
	fullC := strings.Repeat("c", 64)
	fullD := strings.Repeat("d", 64)
	preloadTar := makeSingleFileTar(t, "ld.so.preload", "LD_PRELOAD=/evil.so\n")
	preloadSum := sha256.Sum256([]byte("LD_PRELOAD=/evil.so\n"))
	var preloadRequests atomic.Int32

	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/containers/json":
			fmt.Fprintf(w, `[
				{"Id":%q,"Names":["/web"],"Image":"nginx:1.25","State":"running"},
				{"Id":%q,"Names":["/stopped"],"Image":"alpine:3.20","State":"exited"},
				{"Id":%q,"Names":["/listed"],"Image":"redis:7","State":"running"}
			]`, fullA, fullB, fullC)
		case "/containers/" + fullA[:12] + "/json":
			fmt.Fprintf(w, `{"Id":%q,"Name":"/web","Config":{"Image":"nginx:1.25","User":"nginx"},"State":{"Status":"running"}}`, fullA)
		case "/containers/" + fullB[:12] + "/json":
			fmt.Fprintf(w, `{"Id":%q,"Name":"/stopped","Config":{"Image":"alpine:3.20"},"State":{"Status":"exited"}}`, fullB)
		case "/containers/" + fullC[:12] + "/json":
			fmt.Fprintf(w, `{"Id":%q,"Name":"/inspect","Config":{"Image":"redis:7"},"State":{"Status":"running"}}`, fullD)
		case "/containers/" + fullA + "/archive":
			if r.URL.Query().Get("path") == "/etc/ld.so.preload" {
				preloadRequests.Add(1)
				w.Header().Set("Content-Type", "application/x-tar")
				_, _ = w.Write(preloadTar)
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	})

	posture, socketActive, err := collectDockerWithOptions(context.Background(), "podman", sockPath, true)
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want partial due conflict inspect (err=%v)", got, err)
	}
	if !socketActive {
		t.Fatal("socketActive = false, want true")
	}
	if !posture.Available || len(posture.Containers) != 3 {
		t.Fatalf("posture = %+v, want available with 3 containers", posture)
	}
	if preloadRequests.Load() != 1 {
		t.Fatalf("preload archive requests = %d, want 1", preloadRequests.Load())
	}
	web := posture.Containers[0]
	if web.ID != fullA[:12] || web.FullID != fullA || web.Runtime != "podman" {
		t.Fatalf("container identity = %+v", web)
	}
	if web.PreloadObservation == nil || web.PreloadObservation.State != models.ObservationStatePresent ||
		web.PreloadSHA256 != hex.EncodeToString(preloadSum[:]) || web.PreloadTruncated {
		t.Fatalf("web preload = obs:%+v sha:%q truncated:%v", web.PreloadObservation, web.PreloadSHA256, web.PreloadTruncated)
	}
	if err := models.ValidateObservation(*web.PreloadObservation); err != nil {
		t.Fatalf("web preload observation invalid: %v", err)
	}
	stopped := posture.Containers[1]
	if stopped.PreloadObservation == nil || stopped.PreloadObservation.State != models.ObservationStateUnknown ||
		stopped.PreloadObservation.Reason != models.ObservationReasonSkipped {
		t.Fatalf("stopped preload = %+v, want unknown/skipped", stopped.PreloadObservation)
	}
	conflict := posture.Containers[2]
	if conflict.Name != "listed" {
		t.Fatalf("conflicting inspect data trusted: %+v", conflict)
	}
	if conflict.PreloadObservation == nil || conflict.PreloadObservation.State != models.ObservationStateUnknown ||
		conflict.PreloadObservation.Reason != models.ObservationReasonAmbiguous ||
		conflict.PreloadObservation.Detail != "invalid_or_conflicting_container_identity" {
		t.Fatalf("conflict preload = %+v, want unknown/ambiguous identity detail", conflict.PreloadObservation)
	}
}

func TestCollectDockerPreloadCheckDisabledMakesZeroPreloadRequests(t *testing.T) {
	fullID := strings.Repeat("e", 64)
	var preloadRequests atomic.Int32
	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/containers/json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `[{"Id":%q,"Names":["/web"],"Image":"nginx:1.25","State":"running"}]`, fullID)
		case "/containers/" + fullID[:12] + "/json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"Id":%q,"Name":"/web","Config":{"Image":"nginx:1.25"},"State":{"Status":"running"}}`, fullID)
		default:
			if strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/archive") &&
				r.URL.Query().Get("path") == "/etc/ld.so.preload" {
				preloadRequests.Add(1)
			}
			http.NotFound(w, r)
		}
	})
	posture, socketActive, err := collectDockerWithOptions(context.Background(), "docker", sockPath, false)
	if err != nil {
		t.Fatalf("collectDockerWithOptions: %v", err)
	}
	if !socketActive || len(posture.Containers) != 1 {
		t.Fatalf("socketActive=%v containers=%d", socketActive, len(posture.Containers))
	}
	if preloadRequests.Load() != 0 {
		t.Fatalf("preload archive requests = %d, want 0", preloadRequests.Load())
	}
	if posture.Containers[0].PreloadObservation != nil {
		t.Fatalf("preload observation set while disabled: %+v", posture.Containers[0].PreloadObservation)
	}
}

func TestCollectDockerPreloadCheckCapsRunningContainers(t *testing.T) {
	preloadRequests := atomic.Int32{}
	ids := make([]string, maxContainerPreloadChecks+1)
	shortToFull := make(map[string]string, len(ids))
	for i := range ids {
		ids[i] = fmt.Sprintf("%012x", i+1) + strings.Repeat("0", 52)
		shortToFull[ids[i][:12]] = ids[i]
	}
	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/containers/json" {
			var b strings.Builder
			b.WriteByte('[')
			for i, id := range ids {
				if i > 0 {
					b.WriteByte(',')
				}
				fmt.Fprintf(&b, `{"Id":"%s","Names":["/c%d"],"Image":"img","State":"running"}`, id, i)
			}
			b.WriteByte(']')
			_, _ = w.Write([]byte(b.String()))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/json") {
			short := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/json")
			full := shortToFull[short]
			if full == "" {
				http.NotFound(w, r)
				return
			}
			fmt.Fprintf(w, `{"Id":%q,"Name":"/c","Config":{"Image":"img"},"State":{"Status":"running"}}`, full)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/containers/") && strings.HasSuffix(r.URL.Path, "/archive") {
			id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/containers/"), "/archive")
			if r.URL.Query().Get("path") == "/etc/ld.so.preload" {
				preloadRequests.Add(1)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, `{"message":"Could not find the file /etc/ld.so.preload in container %s"}`, id)
			return
		}
		http.NotFound(w, r)
	})
	posture, socketActive, err := collectDockerWithOptions(context.Background(), "docker", sockPath, true)
	if err != nil {
		t.Fatalf("collectDockerWithOptions: %v", err)
	}
	if !socketActive || len(posture.Containers) != maxContainerPreloadChecks+1 {
		t.Fatalf("socketActive=%v containers=%d", socketActive, len(posture.Containers))
	}
	if preloadRequests.Load() != maxContainerPreloadChecks {
		t.Fatalf("preload archive requests = %d, want %d", preloadRequests.Load(), maxContainerPreloadChecks)
	}
	for i := 0; i < maxContainerPreloadChecks; i++ {
		obs := posture.Containers[i].PreloadObservation
		if obs == nil || obs.State != models.ObservationStateAbsent {
			t.Fatalf("container %d observation = %+v, want absent", i, obs)
		}
	}
	last := posture.Containers[maxContainerPreloadChecks].PreloadObservation
	if last == nil || last.State != models.ObservationStateUnknown || last.Reason != models.ObservationReasonTruncated {
		t.Fatalf("over-cap observation = %+v, want unknown/truncated", last)
	}
}

func TestCollectDockerCLIFallbackPreloadObservations(t *testing.T) {
	fullID := strings.Repeat("f", 64)
	dir := t.TempDir()
	binDir := filepath.Join(dir, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	script := fmt.Sprintf(`#!/bin/sh
if [ "$1" = "ps" ]; then
  echo %s
  exit 0
fi
if [ "$1" = "inspect" ]; then
  cat <<'EOF'
[{"Id":"%s","Name":"/web","Config":{"Image":"nginx:1.25","User":"nginx"},"State":{"Status":"running"}}]
EOF
  exit 0
fi
exit 1
`, fullID, fullID)
	if err := os.WriteFile(filepath.Join(binDir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake docker: %v", err)
	}
	original := safeBinDirs
	safeBinDirs = []string{binDir}
	t.Cleanup(func() { safeBinDirs = original })

	missingSocket := filepath.Join(t.TempDir(), "missing.sock")
	posture, socketActive, err := collectDockerWithOptions(context.Background(), "docker", missingSocket, true)
	if err != nil {
		t.Fatalf("collectDockerWithOptions: %v", err)
	}
	if socketActive {
		t.Fatal("CLI fallback reported socketActive true")
	}
	if !posture.Available || len(posture.Containers) != 1 {
		t.Fatalf("posture = %+v, want available CLI fallback container", posture)
	}
	ctr := posture.Containers[0]
	if ctr.FullID != fullID || ctr.Runtime != "docker" || ctr.ID != fullID[:12] {
		t.Fatalf("CLI container identity = %+v", ctr)
	}
	if ctr.PreloadObservation == nil || ctr.PreloadObservation.State != models.ObservationStateUnknown ||
		ctr.PreloadObservation.Reason != models.ObservationReasonUnsupported {
		t.Fatalf("CLI preload observation = %+v, want unknown/unsupported", ctr.PreloadObservation)
	}
}

func TestCollectContainerPackagesBoundsRetainedRows(t *testing.T) {
	t.Parallel()
	var raw strings.Builder
	for i := 0; i < maxContainerPackagesRetained+5; i++ {
		fmt.Fprintf(&raw, "Package: pkg%d\nStatus: install ok installed\nVersion: 1.0\n\n", i)
	}
	// Stanzas after the package that exceeds retention are not validated.
	raw.WriteString("Package: broken\nStatus: install ok installed\n\n")
	posture := models.DockerPosture{
		Available:  true,
		Containers: []models.DockerContainer{{ID: "aa1122334455", Name: "api", State: "running", Image: "debian:12"}},
	}
	source := &fakeContainerSource{readFn: func(context.Context, string, PackageDBKind) ([]byte, error) {
		return []byte(raw.String()), nil
	}}
	packages, err := collectContainerPackagesWithSource(context.Background(), posture, source)
	if got := statusOf(t, err); got != models.CollectorStatusPartial || !isTruncatedError(err) {
		t.Fatalf("count cap status = %q truncated=%v err=%v, want partial truncated", got, isTruncatedError(err), err)
	}
	if len(packages) != maxContainerPackagesRetained {
		t.Fatalf("packages len = %d, want %d", len(packages), maxContainerPackagesRetained)
	}

	var wide strings.Builder
	longName := strings.Repeat("a", 6000)
	for i := 0; i < 400; i++ {
		fmt.Fprintf(&wide, "Package: p%d%s\nStatus: install ok installed\nVersion: 1.0\n\n", i, longName)
	}
	source = &fakeContainerSource{readFn: func(context.Context, string, PackageDBKind) ([]byte, error) {
		return []byte(wide.String()), nil
	}}
	packages, err = collectContainerPackagesWithSource(context.Background(), posture, source)
	if got := statusOf(t, err); got != models.CollectorStatusPartial || !isTruncatedError(err) {
		t.Fatalf("byte cap status = %q truncated=%v err=%v, want partial truncated", got, isTruncatedError(err), err)
	}
	if len(packages) == 0 || len(packages) >= 400 {
		t.Fatalf("byte cap packages len = %d, want partial subset", len(packages))
	}
}
