package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestCollectFIMPathsHashesWithoutContents(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "passwd")
	content := []byte("root:x:0:0:root:/root:/bin/bash\nSECRET-CONTENT-MARKER\n")
	if err := os.WriteFile(path, content, 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}

	entries, err := collectFIMPaths(context.Background(), []string{path})
	if err != nil {
		t.Fatalf("collectFIMPaths: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}

	entry := entries[0]
	sum := sha256.Sum256(content)
	if want := hex.EncodeToString(sum[:]); entry.SHA256 != want {
		t.Errorf("sha256 = %q, want %q", entry.SHA256, want)
	}
	if !entry.Exists {
		t.Error("entry should exist")
	}
	if entry.Path != path {
		t.Errorf("path = %q, want %q", entry.Path, path)
	}
	if entry.Size != int64(len(content)) {
		t.Errorf("size = %d, want %d", entry.Size, len(content))
	}
	if entry.Mode != "0644" {
		t.Errorf("mode = %q, want 0644", entry.Mode)
	}
	if entry.ModTime.IsZero() || entry.MissingReason != "" {
		t.Errorf("unexpected metadata: %+v", entry)
	}

	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatalf("marshal entry: %v", err)
	}
	if strings.Contains(string(encoded), "SECRET-CONTENT-MARKER") {
		t.Fatal("FIM entry retained file contents")
	}
}

func TestCollectFIMPathsDetectsTamperAndMode(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(path, []byte("PermitRootLogin no\n"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := os.Chtimes(path, base, base); err != nil {
		t.Fatalf("set mtime: %v", err)
	}

	first := mustCollectOne(t, path)
	if first.Mode != "0600" {
		t.Errorf("mode = %q, want 0600", first.Mode)
	}
	if !first.ModTime.Equal(base) {
		t.Errorf("mod_time = %v, want %v", first.ModTime, base)
	}

	if err := os.WriteFile(path, []byte("PermitRootLogin yes\n"), 0o600); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	later := base.Add(time.Hour)
	if err := os.Chtimes(path, later, later); err != nil {
		t.Fatalf("set mtime: %v", err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}

	second := mustCollectOne(t, path)
	if second.SHA256 == first.SHA256 {
		t.Error("content tamper did not change sha256")
	}
	if second.Mode != "0644" {
		t.Errorf("mode after chmod = %q, want 0644", second.Mode)
	}
	if !second.ModTime.Equal(later) {
		t.Errorf("mod_time after tamper = %v, want %v", second.ModTime, later)
	}
}

func TestCollectFIMPathsMissingAndDirectory(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	missing := filepath.Join(dir, "does-not-exist")
	entries, err := collectFIMPaths(context.Background(), []string{missing, dir})
	if err != nil {
		t.Fatalf("collectFIMPaths: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2", len(entries))
	}

	absent := entries[0]
	if absent.Exists || absent.MissingReason != "not_found" || absent.SHA256 != "" {
		t.Errorf("unexpected missing entry: %+v", absent)
	}
	directory := entries[1]
	if directory.Exists || directory.MissingReason != "is_directory" {
		t.Errorf("unexpected directory entry: %+v", directory)
	}
}

func TestCollectFIMPathsMaxSize(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "huge")
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := file.Truncate(MaxFIMFileSize + 1); err != nil {
		file.Close()
		t.Fatalf("truncate: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	entry := mustCollectOne(t, path)
	if !entry.Exists {
		t.Error("oversized file should still be reported as existing")
	}
	if entry.MissingReason != "exceeds_max_size" {
		t.Errorf("missing_reason = %q, want exceeds_max_size", entry.MissingReason)
	}
	if entry.SHA256 != "" {
		t.Error("oversized file must not be hashed")
	}
	if entry.Size <= MaxFIMFileSize {
		t.Errorf("size = %d, want > %d", entry.Size, MaxFIMFileSize)
	}
}

func TestCollectFIMPathsRespectsContext(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	entries, err := collectFIMPaths(ctx, []string{filepath.Join(t.TempDir(), "file")})
	if err == nil {
		t.Fatal("expected ctx error")
	}
	if entries == nil {
		t.Error("entries should be non-nil")
	}
}

func TestMergeFIMPathsCleansDedupesAndSkipsEmpty(t *testing.T) {
	t.Parallel()
	got := mergeFIMPaths(
		[]string{"/etc/passwd", "/etc/hosts/"},
		[]string{" /etc/passwd ", "", "/etc/hosts", "/tmp/custom"},
	)
	want := []string{"/etc/passwd", "/etc/hosts", "/tmp/custom"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestCollectFIMPathsSpecialModeBits(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "suid")
	if err := os.WriteFile(path, []byte("x"), 0o755); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := os.Chmod(path, 0o755|os.ModeSetuid); err != nil {
		t.Fatalf("chmod setuid: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode()&os.ModeSetuid == 0 {
		t.Skip("filesystem does not preserve the setuid bit")
	}

	entry := mustCollectOne(t, path)
	if entry.Mode != "4755" {
		t.Errorf("mode = %q, want 4755", entry.Mode)
	}
}

func createNonRegularTestSocket(t *testing.T, path string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		_ = os.Remove(path)
	})
}

func TestCollectFIMPathsNonRegularFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "sock")
	createNonRegularTestSocket(t, path)

	entry := mustCollectOne(t, path)
	if entry.Exists || entry.MissingReason != "not_regular_file" {
		t.Errorf("unexpected non-regular entry: %+v", entry)
	}
}

func TestCollectFIMObservationPrecedence(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatalf("write empty: %v", err)
	}
	missing := filepath.Join(dir, "missing")
	huge := filepath.Join(dir, "huge")
	file, err := os.Create(huge)
	if err != nil {
		t.Fatalf("create huge: %v", err)
	}
	if err := file.Truncate(MaxFIMFileSize + 1); err != nil {
		file.Close()
		t.Fatalf("truncate huge: %v", err)
	}
	_ = file.Close()
	nonRegular := filepath.Join(dir, "sock")
	createNonRegularTestSocket(t, nonRegular)

	entries, err := collectFIMPaths(context.Background(), []string{empty, missing, huge, dir, nonRegular})
	if err != nil {
		t.Fatalf("collectFIMPaths: %v", err)
	}
	if len(entries) != 5 {
		t.Fatalf("entries len = %d, want 5", len(entries))
	}
	requireFIMObservation(t, entries[0], models.ObservationStatePresent, "", "", true, "")
	if entries[0].SHA256 != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Fatalf("empty file sha256 = %q", entries[0].SHA256)
	}
	requireFIMObservation(t, entries[1], models.ObservationStateAbsent, "", "", false, "not_found")
	requireFIMObservation(t, entries[2], models.ObservationStatePresent, "", "", true, "exceeds_max_size")
	requireFIMObservation(t, entries[3], models.ObservationStateUnknown, models.ObservationReasonUnsupported, "", false, "is_directory")
	requireFIMObservation(t, entries[4], models.ObservationStateUnknown, models.ObservationReasonUnsupported, "", false, "not_regular_file")
}

func requireFIMObservation(t *testing.T, entry models.FIMEntry, state, reason, detail string, exists bool, missingReason string) {
	t.Helper()
	if entry.Exists != exists || entry.MissingReason != missingReason {
		t.Fatalf("entry %s metadata = exists:%v missing:%q, want %v/%q", entry.Path, entry.Exists, entry.MissingReason, exists, missingReason)
	}
	obs := entry.Observation
	if obs == nil {
		t.Fatalf("entry %s missing observation", entry.Path)
	}
	if obs.State != state || obs.Reason != reason || obs.Detail != detail {
		t.Fatalf("entry %s observation = %+v, want state=%q reason=%q detail=%q", entry.Path, obs, state, reason, detail)
	}
	if obs.SchemaVersion != models.CurrentObservationSchemaVersion || obs.ObservedAt == nil || obs.ObservedAt.IsZero() {
		t.Fatalf("entry %s observation metadata invalid: %+v", entry.Path, obs)
	}
	if err := models.ValidateObservation(*obs); err != nil {
		t.Fatalf("entry %s observation invalid: %v", entry.Path, err)
	}
}

func TestCollectFIMPermissionDeniedReturnsPartialWithEntries(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses permission bits")
	}
	dir := t.TempDir()
	readable := filepath.Join(dir, "readable")
	denied := filepath.Join(dir, "denied")
	hiddenDir := filepath.Join(dir, "hidden")
	if err := os.WriteFile(readable, []byte("ok"), 0o644); err != nil {
		t.Fatalf("write readable: %v", err)
	}
	if err := os.WriteFile(denied, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write denied: %v", err)
	}
	if err := os.Chmod(denied, 0); err != nil {
		t.Fatalf("chmod denied: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(denied, 0o600) })
	if err := os.Mkdir(hiddenDir, 0o755); err != nil {
		t.Fatalf("mkdir hidden: %v", err)
	}
	unstatable := filepath.Join(hiddenDir, "file")
	if err := os.WriteFile(unstatable, []byte("x"), 0o600); err != nil {
		t.Fatalf("write unstatable: %v", err)
	}
	if err := os.Chmod(hiddenDir, 0); err != nil {
		t.Fatalf("chmod hidden dir: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(hiddenDir, 0o755) })

	entries, err := collectFIMPaths(context.Background(), []string{readable, denied, unstatable})
	if got := statusOf(t, err); got != models.CollectorStatusPartial {
		t.Fatalf("status = %q, want partial", got)
	}
	if len(entries) != 3 {
		t.Fatalf("entries len = %d, want 3 preserved", len(entries))
	}
	requireFIMObservation(t, entries[0], models.ObservationStatePresent, "", "", true, "")
	requireFIMObservation(t, entries[1], models.ObservationStateUnknown, models.ObservationReasonDenied, "", true, "permission_denied")
	requireFIMObservation(t, entries[2], models.ObservationStateUnknown, models.ObservationReasonDenied, "", false, "permission_denied")
}

func TestDefaultFIMPathsIncludesRCLocal(t *testing.T) {
	found := false
	for _, path := range DefaultFIMPaths {
		if path == "/etc/rc.local" {
			found = true
		}
	}
	if !found {
		t.Fatalf("DefaultFIMPaths = %v, missing /etc/rc.local", DefaultFIMPaths)
	}
}

func mustCollectOne(t *testing.T, path string) models.FIMEntry {
	t.Helper()
	entries, err := collectFIMPaths(context.Background(), []string{path})
	if err != nil {
		t.Fatalf("collectFIMPaths: %v", err)
	}
	if len(entries) != 1 {
		t.Fatalf("got %d entries, want 1", len(entries))
	}
	return entries[0]
}
