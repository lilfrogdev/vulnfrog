package ebpf

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	MaxPodNameBytes       = 253
	MaxPodNamespaceBytes  = 63
	MaxContainerNameBytes = 63
	MaxImageDigestBytes   = 128

	defaultPodCacheMaxEntries  = 4096
	defaultPodCacheTTL         = 5 * time.Minute
	defaultPodRefreshInterval  = 30 * time.Second
	maxPodLogDirs              = 2048
	maxPodLogContainersPerPod  = 16
	maxPodUIDBytes             = 128
	podCacheContainerKeyPrefix = "c:"
	podCachePodKeyPrefix       = "p:"
)

var (
	imageDigestRe = regexp.MustCompile(`^[a-z0-9+._-]+:[0-9a-fA-F]{32,128}$`)
	podUUIDRe     = regexp.MustCompile(`(?i)^[0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}$`)
)

type PodMetadata struct {
	PodUID        string `json:"pod_uid,omitempty"`
	PodName       string `json:"pod_name,omitempty"`
	PodNamespace  string `json:"pod_namespace,omitempty"`
	ContainerName string `json:"container_name,omitempty"`
	ImageDigest   string `json:"image_digest,omitempty"`
}

type PodMetadataEntry struct {
	ContainerID string
	Metadata    PodMetadata
}

type PodMetadataResolver interface {
	Lookup(containerID, podUID string) (PodMetadata, bool)
}

type podMetadataSnapshot struct {
	byContainerID map[string]PodMetadata
	byPodUID      map[string]PodMetadata
}

type podCacheEntry struct {
	containerID string
	metadata    PodMetadata
	updatedAt   time.Time
	seq         uint64
}

type PodMetadataCache struct {
	mu         sync.Mutex
	maxEntries int
	ttl        time.Duration
	now        func() time.Time
	seq        uint64
	entries    map[string]podCacheEntry
	snap       atomic.Pointer[podMetadataSnapshot]
}

func NewPodMetadataCache(maxEntries int, ttl time.Duration) *PodMetadataCache {
	if maxEntries <= 0 {
		maxEntries = defaultPodCacheMaxEntries
	}
	if ttl <= 0 {
		ttl = defaultPodCacheTTL
	}
	c := &PodMetadataCache{
		maxEntries: maxEntries,
		ttl:        ttl,
		now:        time.Now,
		entries:    make(map[string]podCacheEntry),
	}
	c.snap.Store(&podMetadataSnapshot{
		byContainerID: make(map[string]PodMetadata),
		byPodUID:      make(map[string]PodMetadata),
	})
	return c
}

func (c *PodMetadataCache) Lookup(containerID, podUID string) (PodMetadata, bool) {
	if c == nil {
		return PodMetadata{}, false
	}
	snap := c.snap.Load()
	if snap == nil {
		return PodMetadata{}, false
	}
	uid := normalizePodUID(podUID)
	cid := normalizeContainerID(containerID)
	if cid != "" {
		if meta, ok := lookupContainerSnapshot(snap, cid); ok {
			if uid != "" && meta.PodUID != "" && meta.PodUID != uid {
				return PodMetadata{}, false
			}
			if meta.PodUID == "" {
				meta.PodUID = uid
			}
			if podMeta, ok := snap.byPodUID[meta.PodUID]; ok {
				if meta.PodName == "" {
					meta.PodName = podMeta.PodName
				}
				if meta.PodNamespace == "" {
					meta.PodNamespace = podMeta.PodNamespace
				}
			}
			return meta, true
		}
	}
	if uid != "" {
		if meta, ok := snap.byPodUID[uid]; ok {
			return meta, true
		}
	}
	return PodMetadata{}, false
}

func lookupContainerSnapshot(snap *podMetadataSnapshot, cid string) (PodMetadata, bool) {
	if len(cid) < 12 {
		return PodMetadata{}, false
	}
	meta, ok := snap.byContainerID[cid]
	return meta, ok
}

func readDirBounded(dir string, limit int) ([]os.DirEntry, error) {
	if limit <= 0 {
		return nil, nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	entries, err := f.ReadDir(limit)
	if err != nil && !errors.Is(err, io.EOF) {
		return entries, err
	}
	return entries, nil
}

func (c *PodMetadataCache) Upsert(containerID string, meta PodMetadata) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowTime()
	c.pruneLocked(now)
	c.upsertLocked(containerID, meta, now)
	c.evictLocked()
	c.publishLocked()
}

func (c *PodMetadataCache) SyncEntries(entries []PodMetadataEntry) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.nowTime()
	c.pruneLocked(now)
	for _, entry := range entries {
		c.upsertLocked(entry.ContainerID, entry.Metadata, now)
	}
	c.evictLocked()
	c.publishLocked()
}

func (c *PodMetadataCache) RefreshFromPodLogDir(logRoot string) error {
	if c == nil {
		return nil
	}
	root := strings.TrimSpace(logRoot)
	if root == "" {
		return nil
	}
	podDirs, err := readDirBounded(root, maxPodLogDirs)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	sort.Slice(podDirs, func(i, j int) bool { return podDirs[i].Name() < podDirs[j].Name() })
	entries := make([]PodMetadataEntry, 0, min(len(podDirs), maxPodLogDirs))
	inspected := 0
	for _, podDir := range podDirs {
		if inspected >= maxPodLogDirs {
			break
		}
		if !podDir.IsDir() {
			continue
		}
		inspected++
		namespace, podName, podUID, ok := parsePodLogDirName(podDir.Name())
		if !ok {
			continue
		}
		if subDirs, err := readDirBounded(filepath.Join(root, podDir.Name()), maxPodLogContainersPerPod); err == nil {
			containers := 0
			for _, sub := range subDirs {
				if containers >= maxPodLogContainersPerPod {
					break
				}
				if sub.IsDir() {
					containers++
				}
			}
		}
		entries = append(entries, PodMetadataEntry{
			Metadata: PodMetadata{
				PodUID:       podUID,
				PodName:      podName,
				PodNamespace: namespace,
			},
		})
	}
	c.SyncEntries(entries)
	return nil
}

func (c *PodMetadataCache) StartRefreshLoop(ctx context.Context, interval time.Duration, refreshFn func(context.Context) error) func() {
	if ctx == nil {
		ctx = context.Background()
	}
	if interval <= 0 {
		interval = defaultPodRefreshInterval
	}
	if refreshFn == nil {
		return func() {}
	}
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-loopCtx.Done():
				return
			case <-ticker.C:
				_ = refreshFn(loopCtx)
			}
		}
	}()
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func EnrichPodMetadata(evt *models.RuntimeEvent, podUID string, resolver PodMetadataResolver) bool {
	if evt == nil || resolver == nil {
		return false
	}
	meta, ok := resolver.Lookup(evt.ContainerID, podUID)
	if !ok {
		return false
	}
	changed := false
	if evt.PodName == "" && meta.PodName != "" {
		evt.PodName = meta.PodName
		changed = true
	}
	if evt.PodNamespace == "" && meta.PodNamespace != "" {
		evt.PodNamespace = meta.PodNamespace
		changed = true
	}
	if evt.ContainerName == "" && meta.ContainerName != "" {
		evt.ContainerName = meta.ContainerName
		changed = true
	}
	if evt.ImageDigest == "" && meta.ImageDigest != "" {
		evt.ImageDigest = meta.ImageDigest
		changed = true
	}
	return changed
}

func (c *PodMetadataCache) nowTime() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *PodMetadataCache) pruneLocked(now time.Time) {
	if c.ttl <= 0 {
		return
	}
	for key, entry := range c.entries {
		if now.Sub(entry.updatedAt) > c.ttl {
			delete(c.entries, key)
		}
	}
}

func (c *PodMetadataCache) upsertLocked(containerID string, meta PodMetadata, now time.Time) {
	meta = sanitizePodMetadata(meta)
	cid := normalizeContainerID(containerID)
	if cid == "" && meta.PodUID == "" {
		return
	}
	c.seq++
	if cid == "" {
		key := podCachePodKeyPrefix + meta.PodUID
		c.entries[key] = podCacheEntry{
			metadata: PodMetadata{
				PodUID:       meta.PodUID,
				PodName:      meta.PodName,
				PodNamespace: meta.PodNamespace,
			},
			updatedAt: now,
			seq:       c.seq,
		}
		return
	}
	if meta.PodUID == "" && meta.PodName == "" && meta.PodNamespace == "" && meta.ContainerName == "" && meta.ImageDigest == "" {
		return
	}
	key := podCacheContainerKeyPrefix + cid
	c.entries[key] = podCacheEntry{
		containerID: cid,
		metadata:    meta,
		updatedAt:   now,
		seq:         c.seq,
	}
}

func (c *PodMetadataCache) evictLocked() {
	if c.maxEntries <= 0 || len(c.entries) <= c.maxEntries {
		return
	}
	keys := make([]string, 0, len(c.entries))
	for key := range c.entries {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		ei := c.entries[keys[i]]
		ej := c.entries[keys[j]]
		if ei.updatedAt.Equal(ej.updatedAt) {
			if ei.seq != ej.seq {
				return ei.seq < ej.seq
			}
			return keys[i] < keys[j]
		}
		return ei.updatedAt.Before(ej.updatedAt)
	})
	remove := len(keys) - c.maxEntries
	for i := 0; i < remove; i++ {
		delete(c.entries, keys[i])
	}
}

func (c *PodMetadataCache) publishLocked() {
	keys := make([]string, 0, len(c.entries))
	for key := range c.entries {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	next := &podMetadataSnapshot{
		byContainerID: make(map[string]PodMetadata),
		byPodUID:      make(map[string]PodMetadata),
	}
	type podStamp struct {
		updatedAt time.Time
		seq       uint64
	}
	podNow := make(map[string]podStamp)
	prefixOwners := make(map[string]map[string]PodMetadata)
	for _, key := range keys {
		entry := c.entries[key]
		meta := entry.metadata
		if meta.PodUID != "" {
			prev, seen := podNow[meta.PodUID]
			if !seen || entry.updatedAt.After(prev.updatedAt) || (entry.updatedAt.Equal(prev.updatedAt) && entry.seq > prev.seq) {
				next.byPodUID[meta.PodUID] = PodMetadata{
					PodUID:       meta.PodUID,
					PodName:      meta.PodName,
					PodNamespace: meta.PodNamespace,
				}
				podNow[meta.PodUID] = podStamp{updatedAt: entry.updatedAt, seq: entry.seq}
			}
		}
		if entry.containerID == "" {
			continue
		}
		if len(entry.containerID) > 12 {
			next.byContainerID[entry.containerID] = meta
		}
		prefix := entry.containerID
		if len(prefix) > 12 {
			prefix = prefix[:12]
		}
		owners := prefixOwners[prefix]
		if owners == nil {
			owners = make(map[string]PodMetadata)
			prefixOwners[prefix] = owners
		}
		owners[entry.containerID] = meta
	}
	for prefix, owners := range prefixOwners {
		if len(owners) != 1 {
			continue
		}
		for _, meta := range owners {
			next.byContainerID[prefix] = meta
		}
	}
	c.snap.Store(next)
}

func sanitizePodMetadata(meta PodMetadata) PodMetadata {
	return PodMetadata{
		PodUID:        normalizePodUID(meta.PodUID),
		PodName:       sanitizePodField(meta.PodName, MaxPodNameBytes),
		PodNamespace:  sanitizePodField(meta.PodNamespace, MaxPodNamespaceBytes),
		ContainerName: sanitizePodField(meta.ContainerName, MaxContainerNameBytes),
		ImageDigest:   sanitizeImageDigest(meta.ImageDigest),
	}
}

func normalizePodUID(raw string) string {
	s := strings.TrimSpace(stripASCIIControls(raw))
	if s == "" {
		return ""
	}
	if podUUIDRe.MatchString(s) {
		return strings.ToLower(strings.ReplaceAll(s, "_", "-"))
	}
	s = truncateUTF8Bytes(s, maxPodUIDBytes)
	return s
}

func normalizeContainerID(raw string) string {
	s := strings.TrimSpace(stripASCIIControls(raw))
	if s == "" {
		return ""
	}
	s = strings.TrimSuffix(s, ".scope")
	for _, prefix := range containerIDPrefixes {
		if strings.HasPrefix(s, prefix) {
			candidate := strings.TrimPrefix(s, prefix)
			if containerIDRe.MatchString(strings.ToLower(candidate)) {
				s = candidate
			}
			break
		}
	}
	s = strings.ToLower(s)
	return truncateUTF8Bytes(s, 128)
}

func sanitizePodField(raw string, maxBytes int) string {
	s := strings.TrimSpace(stripASCIIControls(raw))
	return truncateUTF8Bytes(s, maxBytes)
}

func sanitizeImageDigest(raw string) string {
	s := strings.TrimSpace(stripASCIIControls(raw))
	if len(s) > MaxImageDigestBytes {
		return ""
	}
	if !imageDigestRe.MatchString(s) {
		return ""
	}
	return s
}

func stripASCIIControls(s string) string {
	needsStrip := false
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			needsStrip = true
			break
		}
	}
	if !needsStrip {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x20 && c != 0x7f {
			out = append(out, c)
		}
	}
	return string(out)
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func parsePodLogDirName(name string) (namespace, podName, podUID string, ok bool) {
	parts := strings.Split(name, "_")
	if len(parts) != 3 {
		return "", "", "", false
	}
	namespace = sanitizePodField(parts[0], MaxPodNamespaceBytes)
	podName = sanitizePodField(parts[1], MaxPodNameBytes)
	podUID = normalizePodUID(parts[2])
	if namespace == "" || podName == "" || podUID == "" {
		return "", "", "", false
	}
	return namespace, podName, podUID, true
}
