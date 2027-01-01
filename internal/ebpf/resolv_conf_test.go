//go:build linux

package ebpf

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestResolvConfNameservers(t *testing.T) {
	content := "# nameserver 127.0.0.1\n; nameserver ::1\nsearch test\nnameserver invalid\nnameserver fe80::1%eth0\nnameserver 1.2.3.4 extra\n" +
		" nameserver\t::ffff:8.8.8.8;comment\nnameserver 8.8.8.8\nnameserver 2001:0db8::1 # note\n"
	for i := 1; i <= 8; i++ {
		content += "nameserver 10.0.0." + strconv.Itoa(i) + "\n"
	}
	want := []string{"8.8.8.8", "2001:db8::1", "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"}
	if got := ParseResolvConfNameservers(content); !slices.Equal(got, want) {
		t.Fatalf("nameservers = %v, want %v", got, want)
	}
}

func TestResolvConfVerification(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	owner := uint32(os.Getuid())
	if err := os.WriteFile(target, []byte("nameserver 1.2.3.4\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readVerifiedResolvConfNameserversWithOwner(target, owner+1); got != nil {
		t.Fatalf("wrong owner returned %v", got)
	}
	if owner != 0 && ReadVerifiedResolvConfNameservers(target) != nil {
		t.Fatal("trusted non-root resolver file")
	}
	if got := readVerifiedResolvConfNameserversWithOwner(dir, owner); got != nil {
		t.Fatalf("directory returned %v", got)
	}
	link := target
	for i := 1; i <= 9; i++ {
		next := filepath.Join(dir, strconv.Itoa(i))
		if err := os.Symlink(filepath.Base(link), next); err != nil {
			t.Fatal(err)
		}
		got := readVerifiedResolvConfNameserversWithOwner(next, owner)
		if (i <= 8 && !slices.Equal(got, []string{"1.2.3.4"})) || (i > 8 && got != nil) {
			t.Fatalf("%d links returned %v", i, got)
		}
		link = next
	}
	inner := filepath.Join(dir, "inner")
	if err := os.Symlink("/etc/hosts", inner); err != nil {
		t.Fatal(err)
	}
	if owner == 0 {
		if err := os.Lchown(inner, 1, -1); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := verifiedResolvConfVersion(inner, 0); ok {
		t.Fatal("trusted a non-root symlink to a root-owned target")
	}
	if err := os.WriteFile(target, []byte("nameserver 1.2.3.4\n"+strings.Repeat(" ", maxResolvConfBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readVerifiedResolvConfNameserversWithOwner(target, owner); got != nil {
		t.Fatalf("oversized file returned %v", got)
	}
}

func TestResolvConfCacheTamper(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "resolv.conf")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	cache := newResolvConfCache(link)
	cache.owner = uint32(os.Getuid())
	write := func(ip string) {
		t.Helper()
		if err := os.WriteFile(target, []byte("nameserver "+ip+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("1.2.3.4")
	got := cache.Nameservers()
	if !slices.Equal(got, []string{"1.2.3.4"}) {
		t.Fatalf("initial read = %v", got)
	}
	got[0] = "changed"
	if !slices.Equal(cache.Nameservers(), []string{"1.2.3.4"}) {
		t.Fatal("caller mutated cache")
	}
	write("2001:db8::1")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if got := cache.Nameservers(); !slices.Equal(got, []string{"2001:db8::1"}) {
				t.Errorf("reload = %v", got)
			}
		})
	}
	wg.Wait()
	for _, mode := range []os.FileMode{0o620, 0o602} {
		if err := os.Chmod(target, mode); err != nil {
			t.Fatal(err)
		}
		if got := cache.Nameservers(); got != nil || cache.servers != nil {
			t.Fatalf("mode %o retained %v", mode, got)
		}
		if err := os.Chmod(target, 0o600); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cache.Nameservers(), []string{"2001:db8::1"}) {
			t.Fatal("trusted configuration did not recover")
		}
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if got := cache.Nameservers(); got != nil {
		t.Fatalf("broken link retained %v", got)
	}
}

func TestResolvConfCacheTransientReadFailureAndEmptyConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 8.8.8.8\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := newResolvConfCache(path)
	cache.owner = uint32(os.Getuid())
	reads := 0
	failOnce := true
	cache.readFn = func(p string, owner uint32, version resolvConfVersion) ([]string, bool) {
		reads++
		if failOnce {
			failOnce = false
			return nil, false
		}
		return readResolvConfVersion(p, owner, version)
	}
	if got := cache.Nameservers(); got != nil {
		t.Fatalf("transient read failure returned %v, want nil", got)
	}
	if got := cache.Nameservers(); !slices.Equal(got, []string{"8.8.8.8"}) {
		t.Fatalf("recovery after transient read failure = %v, want [8.8.8.8]", got)
	}
	if reads != 2 {
		t.Fatalf("read count = %d, want 2", reads)
	}
	// Empty valid config caches cleanly without re-reading unchanged metadata.
	if err := os.WriteFile(path, []byte("# comment only\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := cache.Nameservers(); len(got) != 0 {
		t.Fatalf("empty config returned %v", got)
	}
	if got := cache.Nameservers(); len(got) != 0 {
		t.Fatalf("cached empty config returned %v", got)
	}
	if reads != 3 {
		t.Fatalf("empty config was not cached: read count = %d, want 3", reads)
	}
}
