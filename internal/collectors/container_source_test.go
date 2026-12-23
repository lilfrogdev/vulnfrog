package collectors

import (
	"archive/tar"
	"bytes"
	"context"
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

func TestDockerCompatSourceRPMUnsupportedWithoutRequests(t *testing.T) {
	var requests atomic.Int32
	sockPath := startContainerSourceServer(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		http.NotFound(w, r)
	})
	source := NewDockerCompatSource("docker", sockPath)
	_, err := source.ReadPackageDB(context.Background(), "aa1122334455", PackageDBKindRpm)
	if got := statusOf(t, err); got != models.CollectorStatusUnsupported {
		t.Fatalf("rpm status = %q, want unsupported", got)
	}
	if requests.Load() != 0 {
		t.Fatalf("rpm read made %d HTTP request(s)", requests.Load())
	}
	_, err = source.ReadPackageDB(context.Background(), "aa1122334455", PackageDBKind("rpmdb"))
	if got := statusOf(t, err); got != models.CollectorStatusUnsupported {
		t.Fatalf("unknown kind status = %q, want unsupported", got)
	}
	if requests.Load() != 0 {
		t.Fatalf("unknown kind made %d HTTP request(s)", requests.Load())
	}
}

func TestReadArchiveRegularFileSafeRejectsUnsafeEntries(t *testing.T) {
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

func TestCollectContainerPackagesBoundsRetainedRows(t *testing.T) {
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
