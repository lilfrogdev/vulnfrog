package ebpf

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	testPodUID1 = "0f2d9e1a-1b2c-4d3e-8f90-123456789abc"
	testPodUID2 = "11111111-2222-3333-4444-555555555555"
	testPodUID3 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
	testDigest  = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)

func testContainerID(prefix byte, tail byte) string {
	return strings.Repeat(string(prefix), 12) + strings.Repeat(string(tail), 52)
}

func TestParsePodUIDFromCgroup(t *testing.T) {
	fullID := testContainerID('a', 'b')
	tests := []struct {
		name   string
		cgroup string
		want   string
	}{
		{
			name:   "v1 burstable",
			cgroup: "12:cpuset:/kubepods/burstable/pod" + testPodUID1 + "/cri-containerd-" + fullID + ".scope\n",
			want:   testPodUID1,
		},
		{
			name:   "v1 besteffort without qos",
			cgroup: "3:memory:/kubepods/pod" + testPodUID1 + "/docker-" + fullID + ".scope\n",
			want:   testPodUID1,
		},
		{
			name:   "v2 systemd slice underscores",
			cgroup: "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0f2d9e1a_1b2c_4d3e_8f90_123456789abc.slice/cri-containerd-" + fullID + ".scope\n",
			want:   testPodUID1,
		},
		{
			name:   "multiple lines",
			cgroup: "0::/system.slice/sshd.service\n1:name=systemd:/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod11111111_2222_3333_4444_555555555555.slice/crio-" + fullID + ".scope\n",
			want:   testPodUID2,
		},
		{
			name:   "non kubepods",
			cgroup: "0::/system.slice/docker-" + fullID + ".scope\n",
			want:   "",
		},
		{
			name:   "invalid pod id",
			cgroup: "0::/kubepods/burstable/pod0f1e2d3c/cri-containerd-" + fullID + ".scope\n",
			want:   "",
		},
		{
			name:   "empty",
			cgroup: "",
			want:   "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := parsePodUID(tc.cgroup); got != tc.want {
				t.Fatalf("parsePodUID = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestEnrichFromProcWithPodUIDUsesSingleCgroupRead(t *testing.T) {
	fullID := testContainerID('c', 'd')
	procRoot := t.TempDir()
	dir := filepath.Join(procRoot, "321")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cgroup := "0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod0f2d9e1a_1b2c_4d3e_8f90_123456789abc.slice/cri-containerd-" + fullID + ".scope\n"
	writeTestFile(t, filepath.Join(dir, "cgroup"), cgroup)

	evt := models.RuntimeEvent{PID: 321}
	podUID := enrichFromProcWithPodUID(procRoot, &evt, make([]byte, 4096))
	if podUID != testPodUID1 {
		t.Fatalf("podUID = %q, want %q", podUID, testPodUID1)
	}
	if evt.ContainerID != fullID[:12] {
		t.Fatalf("ContainerID = %q, want %q", evt.ContainerID, fullID[:12])
	}

	existing := models.RuntimeEvent{PID: 321, ContainerID: "preset123456"}
	podUID = enrichFromProcWithPodUID(procRoot, &existing, make([]byte, 4096))
	if podUID != testPodUID1 {
		t.Fatalf("podUID with preset container = %q", podUID)
	}
	if existing.ContainerID != "preset123456" {
		t.Fatalf("preset ContainerID overwritten: %q", existing.ContainerID)
	}

	if got := enrichFromProcWithPodUID(procRoot, nil, make([]byte, 16)); got != "" {
		t.Fatalf("nil event podUID = %q", got)
	}
}

func TestPodMetadataCacheLookupAndPodFallback(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	fullID := testContainerID('a', '1')
	meta := PodMetadata{
		PodUID:        testPodUID1,
		PodName:       "web-0",
		PodNamespace:  "prod",
		ContainerName: "app",
		ImageDigest:   testDigest,
	}
	cache.Upsert("docker-"+fullID+".scope", meta)

	got, ok := cache.Lookup(fullID, "")
	if !ok || got != meta {
		t.Fatalf("full lookup = %+v, %v", got, ok)
	}
	got, ok = cache.Lookup(fullID[:12], "")
	if !ok || got != meta {
		t.Fatalf("prefix lookup = %+v, %v", got, ok)
	}
	got, ok = cache.Lookup("", testPodUID1)
	if !ok {
		t.Fatal("pod UID fallback missing")
	}
	if got.PodUID != testPodUID1 || got.PodName != "web-0" || got.PodNamespace != "prod" {
		t.Fatalf("pod fallback = %+v", got)
	}
	if got.ContainerName != "" || got.ImageDigest != "" {
		t.Fatalf("pod fallback leaked container fields: %+v", got)
	}
	got, ok = cache.Lookup(testContainerID('f', '9'), testPodUID1)
	if !ok || got.ContainerName != "" || got.ImageDigest != "" || got.PodName != "web-0" {
		t.Fatalf("unknown container fallback = %+v, %v", got, ok)
	}
	if _, ok := cache.Lookup("", ""); ok {
		t.Fatal("empty lookup unexpectedly matched")
	}
}

func TestPodMetadataCacheSyncEntriesAndUpdate(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	idA := testContainerID('a', '2')
	idB := testContainerID('b', '3')
	cache.SyncEntries([]PodMetadataEntry{
		{ContainerID: idA, Metadata: PodMetadata{PodUID: testPodUID1, PodName: "api", PodNamespace: "prod", ContainerName: "api", ImageDigest: testDigest}},
		{ContainerID: "docker-" + idB, Metadata: PodMetadata{PodUID: testPodUID2, PodName: "worker", PodNamespace: "jobs", ContainerName: "worker"}},
	})
	if got, ok := cache.Lookup(idB[:12], ""); !ok || got.PodName != "worker" || got.ContainerName != "worker" {
		t.Fatalf("sync entry B lookup = %+v, %v", got, ok)
	}
	updatedDigest := "sha256:" + strings.Repeat("f", 64)
	cache.Upsert(idA, PodMetadata{PodUID: testPodUID1, PodName: "api", PodNamespace: "prod", ContainerName: "api-v2", ImageDigest: updatedDigest})
	got, ok := cache.Lookup(idA[:12], "")
	if !ok || got.ContainerName != "api-v2" || got.ImageDigest != updatedDigest {
		t.Fatalf("updated container lookup = %+v, %v", got, ok)
	}
}

func TestPodMetadataCachePrefixCollisionRejected(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	prefix := "abcdef123456"
	idA := prefix + strings.Repeat("a", 52)
	idB := prefix + strings.Repeat("b", 52)
	metaA := PodMetadata{PodUID: testPodUID1, PodName: "pod-a", PodNamespace: "ns-a", ContainerName: "app-a", ImageDigest: testDigest}
	metaB := PodMetadata{PodUID: testPodUID2, PodName: "pod-b", PodNamespace: "ns-b", ContainerName: "app-b"}
	cache.Upsert(idA, metaA)
	cache.Upsert(idB, metaB)

	if got, ok := cache.Lookup(prefix, ""); ok {
		t.Fatalf("ambiguous prefix resolved to %+v", got)
	}
	if got, ok := cache.Lookup(idA, ""); !ok || got.ContainerName != "app-a" {
		t.Fatalf("full idA lookup = %+v, %v", got, ok)
	}
	if got, ok := cache.Lookup(idB, ""); !ok || got.ContainerName != "app-b" {
		t.Fatalf("full idB lookup = %+v, %v", got, ok)
	}
	got, ok := cache.Lookup(prefix, testPodUID1)
	if !ok {
		t.Fatal("ambiguous prefix with pod UID should fall back to pod metadata")
	}
	if got.PodName != "pod-a" || got.PodNamespace != "ns-a" || got.ContainerName != "" || got.ImageDigest != "" {
		t.Fatalf("ambiguous prefix fallback = %+v", got)
	}
}

func TestPodMetadataCacheFullIDRequiresExactMatch(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	fullID := testContainerID('a', 'b')
	meta := PodMetadata{
		PodUID:        testPodUID1,
		PodName:       "web-0",
		PodNamespace:  "prod",
		ContainerName: "app",
		ImageDigest:   testDigest,
	}
	cache.Upsert(fullID, meta)
	if got, ok := cache.Lookup(fullID[:12], ""); !ok || got.ContainerName != "app" {
		t.Fatalf("12-char lookup = %+v, %v", got, ok)
	}
	unknownFull := fullID[:12] + strings.Repeat("c", 52)
	if got, ok := cache.Lookup(unknownFull, ""); ok {
		t.Fatalf("unknown full ID matched via 12-char prefix: %+v", got)
	}
	got, ok := cache.Lookup(unknownFull, testPodUID1)
	if !ok || got.PodName != "web-0" || got.ContainerName != "" || got.ImageDigest != "" {
		t.Fatalf("unknown full ID pod fallback = %+v, %v", got, ok)
	}

	shortKeyCache := NewPodMetadataCache(0, 0)
	shortKeyCache.Upsert(fullID[:12], meta)
	if got, ok := shortKeyCache.Lookup(fullID, ""); ok {
		t.Fatalf("full ID matched stored 12-char entry: %+v", got)
	}
}

func TestPodMetadataCachePodUIDConflictRejected(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	fullID := testContainerID('b', 'c')
	cache.Upsert(fullID, PodMetadata{
		PodUID:        testPodUID1,
		PodName:       "web-0",
		PodNamespace:  "prod",
		ContainerName: "app",
		ImageDigest:   testDigest,
	})
	cache.Upsert("", PodMetadata{PodUID: testPodUID2, PodName: "other", PodNamespace: "other"})
	if got, ok := cache.Lookup(fullID, testPodUID2); ok {
		t.Fatalf("conflicting pod UID accepted: %+v", got)
	}
	if got, ok := cache.Lookup(fullID[:12], testPodUID2); ok {
		t.Fatalf("conflicting pod UID accepted via prefix: %+v", got)
	}
	if got, ok := cache.Lookup(fullID, testPodUID1); !ok || got.ContainerName != "app" || got.ImageDigest != testDigest {
		t.Fatalf("matching pod UID lookup = %+v, %v", got, ok)
	}
	idEmpty := testContainerID('d', 'e')
	cache.Upsert(idEmpty, PodMetadata{PodName: "web-2", PodNamespace: "prod", ContainerName: "app2"})
	got, ok := cache.Lookup(idEmpty, testPodUID1)
	if !ok || got.PodUID != testPodUID1 || got.ContainerName != "app2" {
		t.Fatalf("empty entry pod UID fill = %+v, %v", got, ok)
	}
}

func TestPodMetadataCacheSanitizationAndCaps(t *testing.T) {
	if MaxPodNameBytes != 253 || MaxPodNamespaceBytes != 63 || MaxContainerNameBytes != 63 || MaxImageDigestBytes != 128 {
		t.Fatalf("unexpected field caps: %d %d %d %d", MaxPodNameBytes, MaxPodNamespaceBytes, MaxContainerNameBytes, MaxImageDigestBytes)
	}
	cache := NewPodMetadataCache(0, 0)
	longPodName := strings.Repeat("p", 300)
	longNamespace := strings.Repeat("n", 100)
	longContainer := strings.Repeat("c", 100)
	id := testContainerID('d', '4')
	cache.Upsert(id, PodMetadata{
		PodUID:        "0F2D9E1A_1B2C_4D3E_8F90_123456789ABC",
		PodName:       " \x00web\n-0\t",
		PodNamespace:  longNamespace,
		ContainerName: longContainer + "\x7f",
		ImageDigest:   " \x00" + testDigest + "\n",
	})
	got, ok := cache.Lookup(id, "")
	if !ok {
		t.Fatal("sanitized entry missing")
	}
	if got.PodUID != testPodUID1 {
		t.Fatalf("normalized PodUID = %q", got.PodUID)
	}
	if got.PodName != "web-0" {
		t.Fatalf("sanitized PodName = %q", got.PodName)
	}
	if len(got.PodNamespace) != MaxPodNamespaceBytes || len(got.ContainerName) != MaxContainerNameBytes {
		t.Fatalf("field caps not applied: ns=%d container=%d", len(got.PodNamespace), len(got.ContainerName))
	}
	if got.ImageDigest != testDigest {
		t.Fatalf("sanitized ImageDigest = %q", got.ImageDigest)
	}

	cache.Upsert(testContainerID('e', '5'), PodMetadata{PodUID: testPodUID1, PodName: longPodName})
	got, ok = cache.Lookup(testContainerID('e', '5'), "")
	if !ok || len(got.PodName) != MaxPodNameBytes {
		t.Fatalf("pod name cap: %d ok=%v", len(got.PodName), ok)
	}

	invalidDigests := []string{
		"not-a-digest",
		"sha256:short",
		"SHA256:" + strings.Repeat("a", 64),
		"sha256:" + strings.Repeat("a", 200),
		"sha256:" + strings.Repeat("g", 64),
	}
	for i, digest := range invalidDigests {
		cid := fmt.Sprintf("%012x", 0x1000+i)
		cache.Upsert(cid, PodMetadata{PodName: "pod", ContainerName: "app", ImageDigest: digest})
		got, ok := cache.Lookup(cid, "")
		if !ok {
			t.Fatalf("entry %d missing", i)
		}
		if got.ImageDigest != "" {
			t.Fatalf("invalid digest %q accepted as %q", digest, got.ImageDigest)
		}
	}
	upperHexDigest := "sha256:" + strings.Repeat("A", 64)
	cache.Upsert(testContainerID('f', '6'), PodMetadata{ImageDigest: upperHexDigest})
	if got, ok := cache.Lookup(testContainerID('f', '6'), ""); !ok || got.ImageDigest != upperHexDigest {
		t.Fatalf("uppercase hex digest = %+v, %v", got, ok)
	}
}

func TestPodMetadataCacheTTLAndEviction(t *testing.T) {
	defaults := NewPodMetadataCache(0, 0)
	if defaults.maxEntries != 4096 || defaults.ttl != 5*time.Minute {
		t.Fatalf("defaults = entries:%d ttl:%v", defaults.maxEntries, defaults.ttl)
	}

	now := time.Unix(1700000000, 0)
	cache := NewPodMetadataCache(2, 10*time.Minute)
	cache.now = func() time.Time { return now }

	idA := testContainerID('a', '7')
	idB := testContainerID('b', '8')
	idC := testContainerID('c', '9')
	idD := testContainerID('d', 'a')

	cache.Upsert(idA, PodMetadata{PodName: "a"})
	now = now.Add(time.Second)
	cache.Upsert(idB, PodMetadata{PodName: "b"})
	now = now.Add(time.Second)
	cache.Upsert(idC, PodMetadata{PodName: "c"})

	if _, ok := cache.Lookup(idA, ""); ok {
		t.Fatal("oldest entry was not evicted at maxEntries")
	}
	if _, ok := cache.Lookup(idB, ""); !ok {
		t.Fatal("entry B unexpectedly evicted")
	}
	if _, ok := cache.Lookup(idC, ""); !ok {
		t.Fatal("entry C unexpectedly evicted")
	}

	now = now.Add(11 * time.Minute)
	cache.Upsert(idD, PodMetadata{PodName: "d"})
	if _, ok := cache.Lookup(idB, ""); ok {
		t.Fatal("expired entry B not pruned")
	}
	if _, ok := cache.Lookup(idC, ""); ok {
		t.Fatal("expired entry C not pruned")
	}
	if got, ok := cache.Lookup(idD, ""); !ok || got.PodName != "d" {
		t.Fatalf("entry D = %+v, %v", got, ok)
	}
}

func TestRefreshFromPodLogDirReadOnly(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	if err := cache.RefreshFromPodLogDir(filepath.Join(t.TempDir(), "missing")); err != nil {
		t.Fatalf("missing root returned error: %v", err)
	}
	if err := cache.RefreshFromPodLogDir(""); err != nil {
		t.Fatalf("empty root returned error: %v", err)
	}

	root := t.TempDir()
	makePodDir := func(dirName string, containers int) {
		podDir := filepath.Join(root, dirName)
		for i := 0; i < containers; i++ {
			containerDir := filepath.Join(podDir, fmt.Sprintf("container-%02d", i))
			if err := os.MkdirAll(containerDir, 0o755); err != nil {
				t.Fatal(err)
			}
			writeTestFile(t, filepath.Join(containerDir, "0.log"), "secret-token-value\n")
		}
	}
	makePodDir("default_web-0_"+testPodUID1, 2)
	makePodDir("kube-system_coredns-abc_"+testPodUID2, 20)
	writeTestFile(t, filepath.Join(root, "ignore.txt"), "not a pod dir\n")
	if err := os.MkdirAll(filepath.Join(root, "invalid_no_uid"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(root, "default_web-0_"+testPodUID1), filepath.Join(root, "prod_link_"+testPodUID3)); err != nil {
		t.Logf("symlink not supported: %v", err)
	}

	if err := cache.RefreshFromPodLogDir(root); err != nil {
		t.Fatalf("refresh error: %v", err)
	}
	got, ok := cache.Lookup("", testPodUID1)
	if !ok || got.PodName != "web-0" || got.PodNamespace != "default" || got.PodUID != testPodUID1 {
		t.Fatalf("pod 1 lookup = %+v, %v", got, ok)
	}
	if got.ContainerName != "" || got.ImageDigest != "" {
		t.Fatalf("log dir refresh populated container fields: %+v", got)
	}
	got, ok = cache.Lookup("", testPodUID2)
	if !ok || got.PodName != "coredns-abc" || got.PodNamespace != "kube-system" {
		t.Fatalf("pod 2 lookup = %+v, %v", got, ok)
	}
	if _, ok := cache.Lookup("", testPodUID3); ok {
		t.Fatal("symlinked pod dir was indexed")
	}

	now := time.Unix(1700001000, 0)
	cache.now = func() time.Time { return now }
	if err := cache.RefreshFromPodLogDir(root); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	makePodDir("default_ephemeral-0_"+testPodUID3, 1)
	if err := cache.RefreshFromPodLogDir(root); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Lookup("", testPodUID3); !ok {
		t.Fatal("ephemeral pod not indexed")
	}
	if err := os.RemoveAll(filepath.Join(root, "default_ephemeral-0_"+testPodUID3)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(6 * time.Minute)
	if err := cache.RefreshFromPodLogDir(root); err != nil {
		t.Fatal(err)
	}
	if _, ok := cache.Lookup("", testPodUID3); ok {
		t.Fatal("stale removed pod still cached after ttl refresh")
	}
	if _, ok := cache.Lookup("", testPodUID1); !ok {
		t.Fatal("active pod missing after refresh")
	}
}

func TestRefreshFromPodLogDirBoundedReadDir(t *testing.T) {
	if _, err := readDirBounded(filepath.Join(t.TempDir(), "missing"), 10); err == nil {
		t.Fatal("missing directory returned nil error")
	}
	root := t.TempDir()
	for i := 0; i < maxPodLogDirs+25; i++ {
		dirName := fmt.Sprintf("ns_pod-%04d_%08x-1111-2222-3333-%012x", i, i+1, i+1)
		if err := os.MkdirAll(filepath.Join(root, dirName), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	probe, err := readDirBounded(root, 7)
	if err != nil {
		t.Fatalf("bounded read error: %v", err)
	}
	if len(probe) != 7 {
		t.Fatalf("bounded read entries = %d, want 7", len(probe))
	}
	cache := NewPodMetadataCache(0, 0)
	if err := cache.RefreshFromPodLogDir(root); err != nil {
		t.Fatalf("refresh error: %v", err)
	}
	hits := 0
	for i := 0; i < maxPodLogDirs+25; i++ {
		uid := fmt.Sprintf("%08x-1111-2222-3333-%012x", i+1, i+1)
		if _, ok := cache.Lookup("", uid); ok {
			hits++
		}
	}
	if hits != maxPodLogDirs {
		t.Fatalf("indexed pods = %d, want %d", hits, maxPodLogDirs)
	}

	manyRoot := t.TempDir()
	podDir := filepath.Join(manyRoot, "ns_many_"+testPodUID3)
	for i := 0; i < maxPodLogContainersPerPod+30; i++ {
		if err := os.MkdirAll(filepath.Join(podDir, fmt.Sprintf("container-%03d", i)), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	manyCache := NewPodMetadataCache(0, 0)
	if err := manyCache.RefreshFromPodLogDir(manyRoot); err != nil {
		t.Fatalf("many-container refresh error: %v", err)
	}
	got, ok := manyCache.Lookup("", testPodUID3)
	if !ok || got.PodName != "many" || got.PodNamespace != "ns" {
		t.Fatalf("many-container pod lookup = %+v, %v", got, ok)
	}
}

func TestStartRefreshLoopAndStop(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	var calls atomic.Int64
	stop := cache.StartRefreshLoop(context.Background(), 5*time.Millisecond, func(ctx context.Context) error {
		if ctx == nil || ctx.Err() != nil {
			return nil
		}
		calls.Add(1)
		return nil
	})
	deadline := time.Now().Add(2 * time.Second)
	for calls.Load() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("refresh loop calls = %d, want >= 2", calls.Load())
		}
		time.Sleep(2 * time.Millisecond)
	}
	stop()
	stop()
	afterStop := calls.Load()
	time.Sleep(25 * time.Millisecond)
	if calls.Load() != afterStop {
		t.Fatalf("refresh loop kept running after stop: %d -> %d", afterStop, calls.Load())
	}

	noopStop := cache.StartRefreshLoop(context.Background(), time.Hour, nil)
	noopStop()
	noopStop()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelStop := cache.StartRefreshLoop(ctx, time.Millisecond, func(context.Context) error {
		calls.Add(1)
		return nil
	})
	cancelStop()
}

func TestPodMetadataCacheConcurrentLookupAndRefresh(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 16; i++ {
		dirName := fmt.Sprintf("ns-%d_pod-%d_%s", i%4, i, fmt.Sprintf("%08x-1111-2222-3333-%012x", i+1, i+1))
		podDir := filepath.Join(root, dirName)
		for j := 0; j < 2; j++ {
			if err := os.MkdirAll(filepath.Join(podDir, fmt.Sprintf("container-%d", j)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	cache := NewPodMetadataCache(64, 5*time.Minute)
	if err := cache.RefreshFromPodLogDir(root); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 16; i++ {
		cid := testContainerID(byte('a'+i%6), byte('0'+i%10))
		cache.Upsert(cid, PodMetadata{
			PodUID:        fmt.Sprintf("%08x-1111-2222-3333-%012x", i+1, i+1),
			PodName:       fmt.Sprintf("pod-%d", i),
			PodNamespace:  fmt.Sprintf("ns-%d", i%4),
			ContainerName: fmt.Sprintf("container-%d", i%2),
			ImageDigest:   testDigest,
		})
	}

	var wg sync.WaitGroup
	var hits atomic.Int64
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func(r int) {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				uid := fmt.Sprintf("%08x-1111-2222-3333-%012x", i%16+1, i%16+1)
				if _, ok := cache.Lookup(testContainerID(byte('a'+(i+r)%6), byte('0'+(i+r)%10)), uid); ok {
					hits.Add(1)
				}
				if _, ok := cache.Lookup("", uid); ok {
					hits.Add(1)
				}
			}
		}(r)
	}
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 40; i++ {
				cid := testContainerID(byte('a'+(i+w)%6), byte('0'+(i+w)%10))
				cache.Upsert(cid, PodMetadata{PodUID: testPodUID1, PodName: "web-0", PodNamespace: "default", ContainerName: "app", ImageDigest: testDigest})
				cache.SyncEntries([]PodMetadataEntry{{ContainerID: cid, Metadata: PodMetadata{PodUID: testPodUID2, PodName: "worker", PodNamespace: "jobs", ContainerName: "worker"}}})
				if err := cache.RefreshFromPodLogDir(root); err != nil {
					t.Errorf("refresh error: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()
	if hits.Load() == 0 {
		t.Fatal("concurrent lookups never hit cache")
	}
}

func TestEnrichPodMetadata(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	fullID := testContainerID('a', 'b')
	cache.Upsert(fullID, PodMetadata{
		PodUID:        testPodUID1,
		PodName:       "web-0",
		PodNamespace:  "prod",
		ContainerName: "app",
		ImageDigest:   testDigest,
	})

	evt := models.RuntimeEvent{ContainerID: fullID[:12]}
	if !EnrichPodMetadata(&evt, testPodUID1, cache) {
		t.Fatal("expected enrichment")
	}
	if evt.PodName != "web-0" || evt.PodNamespace != "prod" || evt.ContainerName != "app" || evt.ImageDigest != testDigest {
		t.Fatalf("enriched event = %+v", evt)
	}

	preset := models.RuntimeEvent{ContainerID: fullID, PodName: "custom-pod", ContainerName: "custom-container"}
	if !EnrichPodMetadata(&preset, testPodUID1, cache) {
		t.Fatal("expected partial enrichment")
	}
	if preset.PodName != "custom-pod" || preset.ContainerName != "custom-container" ||
		preset.PodNamespace != "prod" || preset.ImageDigest != testDigest {
		t.Fatalf("preset preserved event = %+v", preset)
	}

	fallback := models.RuntimeEvent{ContainerID: testContainerID('f', 'f')}
	if !EnrichPodMetadata(&fallback, testPodUID1, cache) {
		t.Fatal("expected pod fallback enrichment")
	}
	if fallback.PodName != "web-0" || fallback.PodNamespace != "prod" ||
		fallback.ContainerName != "" || fallback.ImageDigest != "" {
		t.Fatalf("pod fallback event = %+v", fallback)
	}

	if EnrichPodMetadata(nil, testPodUID1, cache) {
		t.Fatal("nil event enriched")
	}
	if EnrichPodMetadata(&evt, testPodUID1, nil) {
		t.Fatal("nil resolver enriched")
	}
	if EnrichPodMetadata(&models.RuntimeEvent{}, "", cache) {
		t.Fatal("empty lookup enriched")
	}
}

func TestEventToLogEventPodMetadataRoundTrip(t *testing.T) {
	original := models.RuntimeEvent{
		ID:            "evt-pod-1",
		WorkspaceID:   "ws_default",
		HostID:        "host-1",
		Hostname:      "node-1",
		Timestamp:     time.Date(2026, 12, 7, 12, 30, 0, 0, time.UTC),
		Kind:          models.RuntimeKindExec,
		Severity:      models.SeverityHigh,
		PID:           123,
		UID:           1000,
		Comm:          "sh",
		ContainerID:   "abcdef123456",
		PodName:       "web-0",
		PodNamespace:  "prod",
		ContainerName: "app",
		ImageDigest:   testDigest,
		SensorMode:    models.RuntimeModeCoreEBPF,
	}
	logEvt := EventToLogEvent(original)
	want := map[string]string{
		"pod_name":       "web-0",
		"pod_namespace":  "prod",
		"container_name": "app",
		"image_digest":   testDigest,
	}
	for key, value := range want {
		if logEvt.Fields[key] != value {
			t.Fatalf("Fields[%q] = %q, want %q", key, logEvt.Fields[key], value)
		}
	}
	roundTripped := LogEventToRuntimeEvent(logEvt)
	if roundTripped.PodName != original.PodName || roundTripped.PodNamespace != original.PodNamespace ||
		roundTripped.ContainerName != original.ContainerName || roundTripped.ImageDigest != original.ImageDigest {
		t.Fatalf("round trip pod metadata mismatch: %+v", roundTripped)
	}

	withoutPod := EventToLogEvent(models.RuntimeEvent{Comm: "cat", UID: 1000, Severity: models.SeverityInfo})
	for _, key := range []string{"pod_name", "pod_namespace", "container_name", "image_digest"} {
		if _, exists := withoutPod.Fields[key]; exists {
			t.Fatalf("empty pod field %q present: %+v", key, withoutPod.Fields)
		}
	}
	reconstructed := LogEventToRuntimeEvent(withoutPod)
	if reconstructed.PodName != "" || reconstructed.PodNamespace != "" || reconstructed.ContainerName != "" || reconstructed.ImageDigest != "" {
		t.Fatalf("reconstructed empty pod fields = %+v", reconstructed)
	}
}

func TestNewSensorStoresPodEnricher(t *testing.T) {
	cache := NewPodMetadataCache(0, 0)
	sensor := NewSensor(SensorOptions{Enabled: false, PodEnricher: cache})
	if sensor.opts.PodEnricher == nil {
		t.Fatal("PodEnricher not stored in sensor options")
	}
	if _, ok := sensor.opts.PodEnricher.(*PodMetadataCache); !ok {
		t.Fatalf("PodEnricher type = %T", sensor.opts.PodEnricher)
	}
}
