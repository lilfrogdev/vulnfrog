package collectors

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func buildTestELF(t *testing.T, buildID []byte, soname string) []byte {
	t.Helper()
	le := binary.LittleEndian
	var note bytes.Buffer
	name := []byte("GNU\x00")
	_ = binary.Write(&note, le, uint32(len(name)))
	_ = binary.Write(&note, le, uint32(len(buildID)))
	_ = binary.Write(&note, le, uint32(3))
	note.Write(name)
	note.Write(buildID)
	for note.Len()%4 != 0 {
		note.WriteByte(0)
	}

	var strtab bytes.Buffer
	strtab.WriteByte(0)
	strtab.WriteString(soname)
	strtab.WriteByte(0)
	if strtab.Len() <= 1 {
		strtab.WriteByte(0)
	}
	const strAddr = uint64(0x200000)
	const dynAddr = uint64(0x201000)

	var dynamic bytes.Buffer
	writeDyn := func(tag, val uint64) {
		_ = binary.Write(&dynamic, le, tag)
		_ = binary.Write(&dynamic, le, val)
	}
	writeDyn(5, strAddr)
	writeDyn(10, uint64(strtab.Len()))
	if soname != "" {
		writeDyn(14, 1)
	}
	writeDyn(0, 0)

	align := func(n int) int { return (n + 7) &^ 7 }
	buf := make([]byte, 64)
	noteOff := len(buf)
	buf = append(buf, note.Bytes()...)
	buf = append(buf, make([]byte, align(len(buf))-len(buf))...)
	strOff := len(buf)
	buf = append(buf, strtab.Bytes()...)
	buf = append(buf, make([]byte, align(len(buf))-len(buf))...)
	dynOff := len(buf)
	buf = append(buf, dynamic.Bytes()...)
	buf = append(buf, make([]byte, align(len(buf))-len(buf))...)
	shOff := len(buf)

	writeSection := func(secType, flags uint32, addr, offset, size, alignVal, entsize uint64, link uint32) {
		sec := make([]byte, 64)
		le.PutUint32(sec[0:4], 0)
		le.PutUint32(sec[4:8], secType)
		le.PutUint64(sec[8:16], uint64(flags))
		le.PutUint64(sec[16:24], addr)
		le.PutUint64(sec[24:32], offset)
		le.PutUint64(sec[32:40], size)
		le.PutUint32(sec[40:44], link)
		le.PutUint64(sec[48:56], alignVal)
		le.PutUint64(sec[56:64], entsize)
		buf = append(buf, sec...)
	}
	buf = append(buf, make([]byte, 64)...) // null section
	writeSection(7, 0, 0, uint64(noteOff), uint64(note.Len()), 4, 0, 0)
	writeSection(6, 2, dynAddr, uint64(dynOff), uint64(dynamic.Len()), 8, 16, 3)
	writeSection(3, 2, strAddr, uint64(strOff), uint64(strtab.Len()), 1, 0, 0)

	copy(buf[0:16], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	le.PutUint16(buf[16:18], 3)
	le.PutUint16(buf[18:20], 62)
	le.PutUint32(buf[20:24], 1)
	le.PutUint64(buf[32:40], 0)
	le.PutUint64(buf[40:48], uint64(shOff))
	le.PutUint16(buf[52:54], 64)
	le.PutUint16(buf[54:56], 56)
	le.PutUint16(buf[56:58], 0)
	le.PutUint16(buf[58:60], 64)
	le.PutUint16(buf[60:62], 4)
	le.PutUint16(buf[62:64], 0)
	return buf
}

func testELFSectionHeaderOffset(t *testing.T, data []byte, index int) int {
	t.Helper()
	shoff := int(binary.LittleEndian.Uint64(data[40:48]))
	return shoff + index*64
}

func writeProcFixture(t *testing.T, procRoot string, pid int, comm string, start uint64, maps string) string {
	t.Helper()
	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	if err := os.MkdirAll(pidDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stat := fmt.Sprintf("%d (%s) S %s%d 0 0\n", pid, comm, strings.Repeat("0 ", 18), start)
	if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(stat), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pidDir, "maps"), []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}
	return pidDir
}

func writeFixtureLibrary(t *testing.T, root, path string, data []byte) uint64 {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(path, "/")))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, data, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(full)
	if err != nil {
		t.Fatal(err)
	}
	return fileInode(info)
}

func linkProcRoot(t *testing.T, procRoot string, pid int, root string) {
	t.Helper()
	pidDir := filepath.Join(procRoot, fmt.Sprintf("%d", pid))
	if err := os.Symlink(root, filepath.Join(pidDir, "root")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pidDir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[4026531840]", filepath.Join(pidDir, "ns", "mnt")); err != nil {
		t.Fatal(err)
	}
}

func linkSelfNamespace(t *testing.T, procRoot string, selfPID int, namespace string) {
	t.Helper()
	dir := filepath.Join(procRoot, fmt.Sprintf("%d", selfPID), "ns")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(namespace, filepath.Join(dir, "mnt")); err != nil {
		t.Fatal(err)
	}
}

func linkSelfRoot(t *testing.T, procRoot string, selfPID int, root string) {
	t.Helper()
	dir := filepath.Join(procRoot, fmt.Sprintf("%d", selfPID))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(dir, "root")); err != nil {
		t.Fatal(err)
	}
}

func requirePartialStatus(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected partial coverage error")
	}
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusPartial {
		t.Fatalf("error %v is not CollectorStatusPartial", err)
	}
}

func fixtureDeviceString(t *testing.T, root string) string {
	t.Helper()
	info, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	dev, ok := statDeviceString(info)
	if !ok {
		t.Fatal("stat device unavailable")
	}
	return dev
}

func TestCollectLoadedLibrariesProvenanceDeletedAndCache(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	libsslBytes := buildTestELF(t, []byte{0xde, 0xad, 0xbe, 0xef}, "libssl.so.3")
	libcBytes := buildTestELF(t, []byte{0x01, 0x02, 0x03}, "libc.so.6")
	sslInode := writeFixtureLibrary(t, root, "/usr/lib/libssl.so.3", libsslBytes)
	libcInode := writeFixtureLibrary(t, root, "/usr/lib/libc.so.6", libcBytes)
	dev := fixtureDeviceString(t, root)
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)

	maps100 := fmt.Sprintf(
		"7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libssl.so.3\n"+
			"7f0000200000-7f0000201000 r-xp 00000000 %s 9999 /usr/lib/libgone.so.2 (deleted)\n"+
			"7f0000300000-7f0000301000 rw-p 00000000 00:00 0 [heap]\n"+
			"7f0000400000-7f0000401000 r-xp 00000000 %s 7777 /tmp/libignored.so.1\n",
		dev, sslInode, dev, dev)
	writeProcFixture(t, procRoot, 100, "app-a", 11111, maps100)
	linkProcRoot(t, procRoot, 100, root)

	maps200 := fmt.Sprintf(
		"7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libssl.so.3\n"+
			"7f0000100000-7f0000200000 r-xp 00000000 %s %d /usr/lib/libc.so.6\n",
		dev, sslInode, dev, libcInode)
	writeProcFixture(t, procRoot, 200, "app-b", 22222, maps200)
	linkProcRoot(t, procRoot, 200, root)

	dpkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dpkgDir, "libssl3:amd64.list"), []byte("/usr/lib/libssl.so.3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	packages := []models.PackageInfo{{Name: "libssl3", Version: "3.0.13", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"}}

	inspected := map[loadedLibObjectKey]int{}
	opts := defaultLoadedLibsCollectOptions()
	opts.dpkgInfoDir = dpkgDir
	opts.onInspectELFObject = func(device string, inode uint64) {
		inspected[loadedLibObjectKey{device: device, inode: inode}]++
	}
	got, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, packages, opts)
	requirePartialStatus(t, err)
	if len(got) != 4 {
		t.Fatalf("len = %d, want 4: %+v", len(got), got)
	}
	if inspected[loadedLibObjectKey{device: dev, inode: sslInode}] != 1 {
		t.Fatalf("shared libssl inspected %d times, want 1 (bounded cache)", inspected[loadedLibObjectKey{device: dev, inode: sslInode}])
	}

	var deleted, sslA, sslB, libc *models.LoadedLibrary
	for i := range got {
		entry := &got[i]
		switch {
		case entry.Deleted:
			deleted = entry
		case entry.PID == 100:
			sslA = entry
		case entry.PID == 200 && entry.SONAME == "libssl.so.3":
			sslB = entry
		case entry.PID == 200 && entry.SONAME == "libc.so.6":
			libc = entry
		}
	}
	if deleted == nil || deleted.PID != 100 || deleted.Inode != 9999 || deleted.Provenance != "proc_maps_deleted" {
		t.Fatalf("deleted entry wrong: %+v", deleted)
	}
	if deleted.BuildID != "" || deleted.SONAME != "" {
		t.Fatalf("deleted mapping inherited replacement ELF identity: %+v", deleted)
	}
	if deleted.ProcessStart != 11111 || deleted.NamespaceID != "mnt:[4026531840]" {
		t.Fatalf("deleted metadata wrong: %+v", deleted)
	}
	for _, entry := range []*models.LoadedLibrary{sslA, sslB} {
		if entry == nil {
			t.Fatal("missing libssl entry")
		}
		if entry.BuildID != hex.EncodeToString([]byte{0xde, 0xad, 0xbe, 0xef}) || entry.SONAME != "libssl.so.3" {
			t.Fatalf("libssl identity wrong: %+v", entry)
		}
		if entry.PackageName != "libssl3" || entry.Version != "3.0.13" || entry.Architecture != "amd64" {
			t.Fatalf("libssl package correlation wrong: %+v", entry)
		}
		if entry.Provenance != "elf_build_id+dpkg_owner" {
			t.Fatalf("libssl provenance = %q", entry.Provenance)
		}
	}
	if libc == nil || libc.BuildID != "010203" || libc.Provenance != "elf_build_id" || libc.PackageName != "" {
		t.Fatalf("libc entry wrong: %+v", libc)
	}
	for i := 1; i < len(got); i++ {
		a, b := got[i-1], got[i]
		if a.PID > b.PID || (a.PID == b.PID && a.Device > b.Device) ||
			(a.PID == b.PID && a.Device == b.Device && a.Inode > b.Inode) {
			t.Fatalf("entries not sorted deterministically: %+v", got)
		}
	}
}

func TestCollectLoadedLibrariesVerifyInodeAndPIDReuse(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	data := buildTestELF(t, []byte{0xaa, 0xbb}, "libverify.so.1")
	realInode := writeFixtureLibrary(t, root, "/usr/lib/libverify.so.1", data)
	dev := fixtureDeviceString(t, root)
	maps := fmt.Sprintf("7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libverify.so.1\n", dev, realInode+1)
	writeProcFixture(t, procRoot, 300, "verify", 33333, maps)
	linkProcRoot(t, procRoot, 300, root)

	opts := defaultLoadedLibsCollectOptions()
	opts.verifyInode = true
	got, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts)
	if len(got) != 0 {
		t.Fatalf("inode mismatch should drop entry: %+v", got)
	}
	var mismatched interface{ IsTruncated() bool }
	if err == nil || !errors.As(err, &mismatched) || !mismatched.IsTruncated() {
		t.Fatalf("inode mismatch should mark partial: err=%v got=%+v", err, got)
	}

	opts.verifyInode = false
	got, err = collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts)
	requirePartialStatus(t, err)
	if len(got) != 1 || got[0].BuildID != "aabb" {
		t.Fatalf("fixture override entries = %+v", got)
	}

	procRoot2 := t.TempDir()
	writeProcFixture(t, procRoot2, 400, "reuse", 44444, fmt.Sprintf("7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libverify.so.1\n", dev, realInode))
	linkProcRoot(t, procRoot2, 400, root)
	reuseOpts := defaultLoadedLibsCollectOptions()
	reuseOpts.verifyInode = false
	reuseOpts.onAfterMaps = func(pid int) {
		if pid != 400 {
			return
		}
		statPath := filepath.Join(procRoot2, "400", "stat")
		stat := fmt.Sprintf("%d (reuse) S %s%d 0 0\n", 400, strings.Repeat("0 ", 18), uint64(44445))
		if err := os.WriteFile(statPath, []byte(stat), 0o644); err != nil {
			t.Errorf("rewrite stat: %v", err)
		}
	}
	got, err = collectLoadedLibrariesWithOptions(context.Background(), procRoot2, 999999, nil, nil, nil, nil, reuseOpts)
	if len(got) != 0 {
		t.Fatalf("PID reuse should drop entries: %+v", got)
	}
	if err == nil {
		t.Fatal("PID reuse should surface a partial error")
	}
	var truncated interface{ IsTruncated() bool }
	if !errors.As(err, &truncated) || !truncated.IsTruncated() {
		t.Fatalf("error %v does not report truncation/partial", err)
	}
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusPartial {
		t.Fatalf("error %v does not wrap partial status", err)
	}
}

func TestCollectLoadedLibrariesCaps(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	var maps strings.Builder
	elfBytes := buildTestELF(t, []byte{0x11, 0x22}, "libmany.so.1")
	dev := fixtureDeviceString(t, root)
	for i := range loadedLibsMaxELFObjects + 2 {
		libPath := fmt.Sprintf("/usr/lib/libmany%03d.so.1", i)
		inode := writeFixtureLibrary(t, root, libPath, elfBytes)
		fmt.Fprintf(&maps, "7f%08x000-7f%08x100 r-xp 00000000 %s %d %s\n", i, i, dev, inode, libPath)
	}
	writeProcFixture(t, procRoot, 500, "many", 55555, maps.String())
	linkProcRoot(t, procRoot, 500, root)

	got, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, defaultLoadedLibsCollectOptions())
	if len(got) != loadedLibsMaxELFObjects {
		t.Fatalf("len = %d, want %d", len(got), loadedLibsMaxELFObjects)
	}
	if err == nil {
		t.Fatal("cap hit should return partial truncated error")
	}
	var truncated interface{ IsTruncated() bool }
	if !errors.As(err, &truncated) || !truncated.IsTruncated() {
		t.Fatalf("error %v not marked truncated", err)
	}

	// Serialized JSON budget is enforced at the actual 256 KiB limit.
	huge := make([]models.LoadedLibrary, 6)
	for i := range huge {
		huge[i] = models.LoadedLibrary{
			PID:        i + 1,
			Device:     "08:01",
			Inode:      uint64(i + 1),
			Version:    strings.Repeat("v", 60<<10),
			Provenance: "elf_build_id",
		}
	}
	capped, wasCapped := finalizeLoadedLibraries(huge, loadedLibsMaxELFObjects, loadedLibsMaxSerializedBytes)
	if !wasCapped {
		t.Fatal("oversized serialized evidence should be flagged capped")
	}
	raw, err := json.Marshal(capped)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > loadedLibsMaxSerializedBytes {
		t.Fatalf("serialized bytes = %d > %d", len(raw), loadedLibsMaxSerializedBytes)
	}
	if len(capped) == 0 || len(capped) >= len(huge) {
		t.Fatalf("capped len = %d, want partial set", len(capped))
	}
}

func TestFinalizeLoadedLibrariesDeterministicOrder(t *testing.T) {
	t.Parallel()
	entries := []models.LoadedLibrary{
		{PID: 2, Device: "08:01", Inode: 10, SONAME: "b.so", BuildID: "ff", Provenance: "elf_build_id"},
		{PID: 1, Device: "08:01", Inode: 20, SONAME: "a.so", BuildID: "aa", Provenance: "elf_build_id"},
		{PID: 1, Device: "08:01", Inode: 10, SONAME: "z.so", BuildID: "bb", Provenance: "elf_build_id"},
		{PID: 1, Device: "08:01", Inode: 10, SONAME: "a.so", BuildID: "cc", Provenance: "elf_build_id"},
	}
	got, capped := finalizeLoadedLibraries(entries, 10, loadedLibsMaxSerializedBytes)
	if capped {
		t.Fatal("small set should not be capped")
	}
	want := []struct {
		pid    int
		inode  uint64
		soname string
	}{
		{1, 10, "a.so"},
		{1, 10, "z.so"},
		{1, 20, "a.so"},
		{2, 10, "b.so"},
	}
	for i, w := range want {
		if got[i].PID != w.pid || got[i].Inode != w.inode || got[i].SONAME != w.soname {
			t.Fatalf("order[%d] = %+v, want %+v", i, got[i], w)
		}
	}
}

func TestCollectProcessLibrariesSinglePassCombinesStaleAndLoaded(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	data := buildTestELF(t, []byte{0xca, 0xfe}, "libcombo.so.1")
	inode := writeFixtureLibrary(t, root, "/usr/lib/libcombo.so.1", data)
	dev := fixtureDeviceString(t, root)
	maps := fmt.Sprintf(
		"7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libcombo.so.1\n"+
			"7f0000200000-7f0000201000 r-xp 00000000 %s 424242 /usr/lib/libstale.so.2 (deleted)\n",
		dev, inode, dev)
	writeProcFixture(t, procRoot, 700, "combo", 77777, maps)
	linkProcRoot(t, procRoot, 700, root)

	opts := defaultLoadedLibsCollectOptions()
	res := collectProcessLibrariesFromProc(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts, true)
	requirePartialStatus(t, res.LoadedErr)
	if res.StaleErr != nil {
		t.Fatalf("StaleErr = %v", res.StaleErr)
	}
	if len(res.Loaded) != 2 {
		t.Fatalf("Loaded len = %d, want 2: %+v", len(res.Loaded), res.Loaded)
	}
	if len(res.Stale) != 1 || res.Stale[0].PID != 700 || len(res.Stale[0].DeletedLibs) != 1 || res.Stale[0].DeletedLibs[0] != "/usr/lib/libstale.so.2" {
		t.Fatalf("Stale = %+v", res.Stale)
	}
}

func TestLoadedLibrariesNamespaceScopedDpkgAndArchExact(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	data := buildTestELF(t, []byte{0xab, 0xcd}, "libns.so.1")
	inode := writeFixtureLibrary(t, root, "/usr/lib/libns.so.1", data)
	dev := fixtureDeviceString(t, root)
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)

	maps := fmt.Sprintf("7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libns.so.1\n", dev, inode)
	writeProcFixture(t, procRoot, 800, "hostproc", 80001, maps)
	linkProcRoot(t, procRoot, 800, root)
	writeProcFixture(t, procRoot, 801, "containerproc", 80002, maps)
	linkProcRoot(t, procRoot, 801, root)
	containerNS := filepath.Join(procRoot, "801", "ns", "mnt")
	if err := os.Remove(containerNS); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("mnt:[4026531999]", containerNS); err != nil {
		t.Fatal(err)
	}
	chrootRoot := t.TempDir()
	chrootInode := writeFixtureLibrary(t, chrootRoot, "/usr/lib/libns.so.1", data)
	chrootDev := fixtureDeviceString(t, chrootRoot)
	chrootMaps := fmt.Sprintf("7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libns.so.1\n", chrootDev, chrootInode)
	writeProcFixture(t, procRoot, 802, "chrootproc", 80003, chrootMaps)
	linkProcRoot(t, procRoot, 802, chrootRoot)

	dpkgDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dpkgDir, "libns1:amd64.list"), []byte("/usr/lib/libns.so.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := defaultLoadedLibsCollectOptions()
	opts.dpkgInfoDir = dpkgDir

	wrongArch := []models.PackageInfo{{Name: "libns1", Version: "1.0", Arch: "arm64", Ecosystem: "Ubuntu", Manager: "dpkg"}}
	got, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, wrongArch, opts)
	requirePartialStatus(t, err)
	for _, entry := range got {
		if entry.PackageName != "" || entry.Architecture != "" || entry.Provenance != "elf_build_id" {
			t.Fatalf("wrong arch package attributed: %+v", entry)
		}
	}

	rightArch := append(wrongArch, models.PackageInfo{Name: "libns1", Version: "1.0", Arch: "amd64", Ecosystem: "Ubuntu", Manager: "dpkg"})
	got, err = collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, rightArch, opts)
	requirePartialStatus(t, err)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3: %+v", len(got), got)
	}
	for _, entry := range got {
		switch entry.PID {
		case 800:
			if entry.PackageName != "libns1" || entry.Architecture != "amd64" || entry.Provenance != "elf_build_id+dpkg_owner" {
				t.Fatalf("host namespace package attribution wrong: %+v", entry)
			}
		case 801:
			if entry.PackageName != "" || entry.Architecture != "" || entry.Provenance != "elf_build_id" {
				t.Fatalf("container namespace inherited host dpkg ownership: %+v", entry)
			}
		case 802:
			if entry.PackageName != "" || entry.Architecture != "" || entry.Provenance != "elf_build_id" {
				t.Fatalf("chroot process inherited host dpkg ownership: %+v", entry)
			}
		default:
			t.Fatalf("unexpected pid: %+v", entry)
		}
	}
}

func buildTestELFWithSectionNames(t *testing.T, sectionCount, nameLen int) []byte {
	t.Helper()
	le := binary.LittleEndian
	buf := make([]byte, 64)
	shstrOff := len(buf)
	buf = append(buf, 0)
	for range nameLen {
		buf = append(buf, 'a')
	}
	buf = append(buf, 0)
	strSize := uint64(len(buf) - shstrOff)
	for len(buf)%8 != 0 {
		buf = append(buf, 0)
	}
	shOff := len(buf)
	for i := range sectionCount {
		sec := make([]byte, 64)
		switch i {
		case 0:
		case 1:
			le.PutUint32(sec[4:8], 3)
			le.PutUint64(sec[24:32], uint64(shstrOff))
			le.PutUint64(sec[32:40], strSize)
			le.PutUint64(sec[48:56], 1)
		default:
			le.PutUint32(sec[0:4], 1)
			le.PutUint32(sec[4:8], 1)
		}
		buf = append(buf, sec...)
	}
	copy(buf[0:16], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	le.PutUint16(buf[16:18], 3)
	le.PutUint16(buf[18:20], 62)
	le.PutUint32(buf[20:24], 1)
	le.PutUint64(buf[40:48], uint64(shOff))
	le.PutUint16(buf[52:54], 64)
	le.PutUint16(buf[54:56], 56)
	le.PutUint16(buf[58:60], 64)
	le.PutUint16(buf[60:62], uint16(sectionCount))
	le.PutUint16(buf[62:64], 1)
	return buf
}

func TestPrevalidateELFRejectsAggregateSectionNameAllocation(t *testing.T) {
	t.Parallel()
	valid := buildTestELFWithSectionNames(t, 10, 1024)
	if err := prevalidateELF(bytes.NewReader(valid), int64(len(valid))); err != nil {
		t.Fatalf("valid ELF prevalidate error = %v", err)
	}
	oversized := buildTestELFWithSectionNames(t, 300, 1024)
	if err := prevalidateELF(bytes.NewReader(oversized), int64(len(oversized))); err == nil || !strings.Contains(err.Error(), "section name") {
		t.Fatalf("aggregate section name allocation error = %v", err)
	}
}

func TestExtractELFIdentityRejectsMalformedAndCompressed(t *testing.T) {
	t.Parallel()
	valid := buildTestELF(t, []byte{0xde, 0xad, 0xbe, 0xef}, "libsafe.so.1")
	buildID, soname, err := extractELFIdentity(bytes.NewReader(valid), int64(len(valid)))
	if err != nil {
		t.Fatalf("valid ELF error = %v", err)
	}
	if buildID != "deadbeef" || soname != "libsafe.so.1" {
		t.Fatalf("valid ELF = (%q, %q)", buildID, soname)
	}

	cases := map[string][]byte{
		"truncated header": valid[:40],
		"bad magic": func() []byte {
			b := append([]byte(nil), valid...)
			b[0] = 'X'
			return b
		}(),
		"huge section count": func() []byte {
			b := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint16(b[60:62], 60000)
			return b
		}(),
		"note section out of bounds": func() []byte {
			b := append([]byte(nil), valid...)
			sh := testELFSectionHeaderOffset(t, b, 1)
			binary.LittleEndian.PutUint64(b[sh+24:sh+32], uint64(len(b)+100))
			return b
		}(),
		"compressed note section": func() []byte {
			b := append([]byte(nil), valid...)
			sh := testELFSectionHeaderOffset(t, b, 1)
			flags := binary.LittleEndian.Uint64(b[sh+8 : sh+16])
			binary.LittleEndian.PutUint64(b[sh+8:sh+16], flags|uint64(0x800))
			return b
		}(),
		"compressed shstrtab": func() []byte {
			b := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint16(b[62:64], 3)
			sh := testELFSectionHeaderOffset(t, b, 3)
			flags := binary.LittleEndian.Uint64(b[sh+8 : sh+16])
			binary.LittleEndian.PutUint64(b[sh+8:sh+16], flags|uint64(0x800))
			return b
		}(),
		"oversized section header count": func() []byte {
			b := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint16(b[60:62], loadedLibsMaxSectionHeaders+1)
			return b
		}(),
		"section header table out of bounds": func() []byte {
			b := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint64(b[40:48], uint64(len(b)))
			return b
		}(),
		"oversized shstrtab": func() []byte {
			b := append([]byte(nil), valid...)
			binary.LittleEndian.PutUint16(b[62:64], 3)
			sh := testELFSectionHeaderOffset(t, b, 3)
			off := binary.LittleEndian.Uint64(b[sh+24 : sh+32])
			newSize := uint64(loadedLibsMaxDynStrBytes + 1)
			binary.LittleEndian.PutUint64(b[sh+32:sh+40], newSize)
			if uint64(len(b)) < off+newSize {
				b = append(b, make([]byte, int(off+newSize)-len(b))...)
			}
			return b
		}(),
		"oversized note section": func() []byte {
			b := append([]byte(nil), valid...)
			sh := testELFSectionHeaderOffset(t, b, 1)
			off := binary.LittleEndian.Uint64(b[sh+24 : sh+32])
			newSize := uint64(loadedLibsMaxNoteBytes + 1)
			binary.LittleEndian.PutUint64(b[sh+32:sh+40], newSize)
			if uint64(len(b)) < off+newSize {
				b = append(b, make([]byte, int(off+newSize)-len(b))...)
			}
			return b
		}(),
		"dynamic section out of bounds": func() []byte {
			b := append([]byte(nil), valid...)
			sh := testELFSectionHeaderOffset(t, b, 2)
			binary.LittleEndian.PutUint64(b[sh+32:sh+40], uint64(len(b)))
			return b
		}(),
		"not an elf": []byte(strings.Repeat("not-elf", 8)),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := extractELFIdentity(bytes.NewReader(data), int64(len(data))); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestCollectLoadedLibrariesEmptyMapsUnavailable(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	writeProcFixture(t, procRoot, 100, "kworker/0:0", 11111, "")
	opts := defaultLoadedLibsCollectOptions()
	opts.dpkgInfoDir = t.TempDir()
	_, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts)
	var statusErr collectorStatusError
	if !errors.As(err, &statusErr) || statusErr.status != models.CollectorStatusUnavailable {
		t.Fatalf("empty maps status = %v, want unavailable", err)
	}
}

func TestCollectLoadedLibrariesScanErrorsPartial(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	validMaps := "7f0000000000-7f0000100000 rw-p 00000000 00:00 0 [heap]\n"
	writeProcFixture(t, procRoot, 100, "ok", 11111, validMaps)
	badComm := writeProcFixture(t, procRoot, 101, "badcomm", 11112, validMaps)
	if err := os.Remove(filepath.Join(badComm, "comm")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(badComm, "comm"), 0o755); err != nil {
		t.Fatal(err)
	}
	badMaps := writeProcFixture(t, procRoot, 102, "badmaps", 11113, validMaps)
	mapsPath := filepath.Join(badMaps, "maps")
	if err := os.Remove(mapsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mapsPath, mapsPath); err != nil {
		t.Fatal(err)
	}
	opts := defaultLoadedLibsCollectOptions()
	opts.dpkgInfoDir = t.TempDir()
	_, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts)
	requirePartialStatus(t, err)
	if !strings.Contains(err.Error(), "/proc maps scan failed") {
		t.Fatalf("error = %v, want scan failure reason", err)
	}
}

func TestCollectLoadedLibrariesFIFODoesNotBlock(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	fifoPath := filepath.Join(root, "usr", "lib", "libfifo.so.1")
	if err := os.MkdirAll(filepath.Dir(fifoPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	info, err := os.Stat(fifoPath)
	if err != nil {
		t.Fatal(err)
	}
	dev := fixtureDeviceString(t, root)
	maps := fmt.Sprintf("7f0000000000-7f0000100000 r-xp 00000000 %s %d /usr/lib/libfifo.so.1\n", dev, fileInode(info))
	writeProcFixture(t, procRoot, 600, "fifo", 66666, maps)
	linkProcRoot(t, procRoot, 600, root)
	opts := defaultLoadedLibsCollectOptions()
	opts.dpkgInfoDir = t.TempDir()
	done := make(chan struct{})
	var got []models.LoadedLibrary
	var collectErr error
	go func() {
		defer close(done)
		got, collectErr = collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("opening FIFO mapping blocked")
	}
	if len(got) != 0 {
		t.Fatalf("FIFO mapping should not yield entries: %+v", got)
	}
	requirePartialStatus(t, collectErr)
}

type testCountingReaderAt struct {
	r     *bytes.Reader
	calls int
}

func (c *testCountingReaderAt) ReadAt(p []byte, off int64) (int, error) {
	c.calls++
	return c.r.ReadAt(p, off)
}

type testEOFReaderAt struct {
	r *bytes.Reader
}

func (e *testEOFReaderAt) ReadAt(p []byte, off int64) (int, error) {
	n, err := e.r.ReadAt(p, off)
	if err == nil && n == len(p) && off+int64(n) == e.r.Size() {
		return n, io.EOF
	}
	return n, err
}

func buildTestELFWithProgramHeaders(t *testing.T, count int) []byte {
	t.Helper()
	le := binary.LittleEndian
	buf := make([]byte, 64)
	for range count {
		ph := make([]byte, 56)
		le.PutUint32(ph[0:4], 1)
		buf = append(buf, ph...)
	}
	copy(buf[0:16], []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	le.PutUint16(buf[16:18], 3)
	le.PutUint16(buf[18:20], 62)
	le.PutUint32(buf[20:24], 1)
	le.PutUint64(buf[32:40], 64)
	le.PutUint16(buf[52:54], 64)
	le.PutUint16(buf[54:56], 56)
	le.PutUint16(buf[56:58], uint16(count))
	le.PutUint16(buf[58:60], 64)
	return buf
}

func TestPrevalidateELFBatchedHeaderReads(t *testing.T) {
	t.Parallel()
	validSections := buildTestELFWithSectionNames(t, 70, 1)
	sectionReader := &testCountingReaderAt{r: bytes.NewReader(validSections)}
	if err := prevalidateELF(sectionReader, int64(len(validSections))); err != nil {
		t.Fatalf("valid 70-section ELF error = %v", err)
	}
	if sectionReader.calls != 5 {
		t.Fatalf("section header ReadAt calls = %d, want 5", sectionReader.calls)
	}

	validPrograms := buildTestELFWithProgramHeaders(t, 70)
	programReader := &testCountingReaderAt{r: bytes.NewReader(validPrograms)}
	if err := prevalidateELF(programReader, int64(len(validPrograms))); err != nil {
		t.Fatalf("valid 70-program ELF error = %v", err)
	}
	if programReader.calls != 4 {
		t.Fatalf("program header ReadAt calls = %d, want 4", programReader.calls)
	}

	badSections := buildTestELFWithSectionNames(t, 70, 1)
	shoff := int(binary.LittleEndian.Uint64(badSections[40:48]))
	sh := shoff + 69*64
	flags := binary.LittleEndian.Uint64(badSections[sh+8 : sh+16])
	binary.LittleEndian.PutUint64(badSections[sh+8:sh+16], flags|uint64(0x800))
	if err := prevalidateELF(bytes.NewReader(badSections), int64(len(badSections))); err == nil || !strings.Contains(err.Error(), "compressed ELF section 69 rejected") {
		t.Fatalf("partial final section batch error = %v", err)
	}

	badPrograms := buildTestELFWithProgramHeaders(t, 70)
	ph := 64 + 67*56
	binary.LittleEndian.PutUint64(badPrograms[ph+8:ph+16], uint64(len(badPrograms)))
	binary.LittleEndian.PutUint64(badPrograms[ph+32:ph+40], 1)
	if err := prevalidateELF(bytes.NewReader(badPrograms), int64(len(badPrograms))); err == nil || !strings.Contains(err.Error(), "ELF program header out of bounds") {
		t.Fatalf("partial final program batch error = %v", err)
	}
}

func TestPrevalidateELFReadErrorPrecedesFinalHeaderValidation(t *testing.T) {
	t.Parallel()
	badSections := buildTestELFWithSectionNames(t, 70, 1)
	shoff := int(binary.LittleEndian.Uint64(badSections[40:48]))
	sh := shoff + 69*64
	flags := binary.LittleEndian.Uint64(badSections[sh+8 : sh+16])
	binary.LittleEndian.PutUint64(badSections[sh+8:sh+16], flags|uint64(0x800))
	if err := prevalidateELF(&testEOFReaderAt{r: bytes.NewReader(badSections)}, int64(len(badSections))); !errors.Is(err, io.EOF) {
		t.Fatalf("final section header error = %v, want io.EOF", err)
	}

	badPrograms := buildTestELFWithProgramHeaders(t, 70)
	ph := 64 + 69*56
	binary.LittleEndian.PutUint64(badPrograms[ph+8:ph+16], uint64(len(badPrograms)))
	binary.LittleEndian.PutUint64(badPrograms[ph+32:ph+40], 1)
	if err := prevalidateELF(&testEOFReaderAt{r: bytes.NewReader(badPrograms)}, int64(len(badPrograms))); !errors.Is(err, io.EOF) {
		t.Fatalf("final program header error = %v, want io.EOF", err)
	}

	// Short batch reads still validate complete headers read before EOF.
	shortSections := buildTestELFWithSectionNames(t, 2, 1)
	shortShoff := int(binary.LittleEndian.Uint64(shortSections[40:48]))
	shortShFlags := binary.LittleEndian.Uint64(shortSections[shortShoff+8 : shortShoff+16])
	binary.LittleEndian.PutUint64(shortSections[shortShoff+8:shortShoff+16], shortShFlags|uint64(0x800))
	if err := prevalidateELF(bytes.NewReader(shortSections[:shortShoff+64]), int64(len(shortSections))); err == nil || !strings.Contains(err.Error(), "compressed ELF section 0 rejected") {
		t.Fatalf("short section batch error = %v, want compressed ELF section 0 rejected", err)
	}

	shortPrograms := buildTestELFWithProgramHeaders(t, 2)
	binary.LittleEndian.PutUint64(shortPrograms[64+8:64+16], uint64(len(shortPrograms)))
	binary.LittleEndian.PutUint64(shortPrograms[64+32:64+40], 1)
	if err := prevalidateELF(bytes.NewReader(shortPrograms[:64+56]), int64(len(shortPrograms))); err == nil || !strings.Contains(err.Error(), "ELF program header out of bounds") {
		t.Fatalf("short program batch error = %v, want ELF program header out of bounds", err)
	}
}

func TestAppendStaleProcessBoundsDeletedLibsBackingArray(t *testing.T) {
	t.Parallel()
	collector := loadedLibsCollector{wantStale: true, rawStaleLimit: 2}
	deleted := make([]string, 0, 4096)
	for i := range 64 {
		deleted = append(deleted, fmt.Sprintf("/usr/lib/lib%02d.so", i))
	}
	collector.appendStaleProcess(loadedLibProcessScan{pid: 123, comm: "demo", deletedPaths: deleted})
	if len(collector.rawStale) != 1 {
		t.Fatalf("rawStale len = %d, want 1", len(collector.rawStale))
	}
	libs := collector.rawStale[0].DeletedLibs
	if len(libs) != staleLibsMaxLibsPerProc {
		t.Fatalf("DeletedLibs len = %d, want %d", len(libs), staleLibsMaxLibsPerProc)
	}
	if cap(libs) > staleLibsMaxLibsPerProc {
		t.Fatalf("DeletedLibs cap = %d, want <= %d", cap(libs), staleLibsMaxLibsPerProc)
	}
}

func TestLoadDpkgOwnersBoundedFiltersAndPreservesBudgets(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	aList := "  /usr/lib/libfoo.so.1  \n" +
		"/usr/share/doc/readme\n" +
		"/usr/lib/../lib/libclean.so.2\n" +
		"/usr/lib/libdup.so.1\n" +
		"/usr/bin/tool\n"
	bList := "/usr/lib/libdup.so.1\n" +
		"/usr/lib/libbar.so\n" +
		"/usr/lib/libfoo.so.1\n"
	if err := os.WriteFile(filepath.Join(dir, "a.list"), []byte(aList), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.list"), []byte(bList), 0o644); err != nil {
		t.Fatal(err)
	}
	owners, truncated, loaded := loadDpkgOwnersBounded(dir)
	if truncated || !loaded {
		t.Fatalf("truncated=%v loaded=%v, want false/true", truncated, loaded)
	}
	want := map[string]string{
		"/usr/lib/libfoo.so.1":   "a",
		"/usr/lib/libclean.so.2": "a",
		"/usr/lib/libdup.so.1":   "a",
		"/usr/lib/libbar.so":     "b",
	}
	if len(owners) != len(want) {
		t.Fatalf("owners = %+v, want %+v", owners, want)
	}
	for path, pkg := range want {
		if owners[path] != pkg {
			t.Fatalf("owner[%q] = %q, want %q (all=%+v)", path, owners[path], pkg, owners)
		}
	}

	loadedDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(loadedDir, "t1.list"), []byte("/usr/lib/libfirst.so.1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(loadedDir, "absent.list"), filepath.Join(loadedDir, "broken.list")); err != nil {
		t.Fatal(err)
	}
	owners, truncated, loaded = loadDpkgOwnersBounded(loadedDir)
	if truncated || loaded {
		t.Fatalf("missing-file truncated=%v loaded=%v, want false/false", truncated, loaded)
	}
	if owners["/usr/lib/libfirst.so.1"] != "t1" {
		t.Fatalf("owners after missing file = %+v", owners)
	}

	truncDir := t.TempDir()
	fillerLine := "/usr/share/doc/filler\n"
	filler := strings.Repeat(fillerLine, (loadedLibsMaxDpkgListFileBytes/len(fillerLine))+100)
	content := "/usr/lib/libfirst.so.1\n" + filler + "/usr/lib/libbeyond.so.1\n"
	if err := os.WriteFile(filepath.Join(truncDir, "t1.list"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	owners, truncated, loaded = loadDpkgOwnersBounded(truncDir)
	if !truncated || !loaded {
		t.Fatalf("oversized list truncated=%v loaded=%v, want true/true", truncated, loaded)
	}
	if owners["/usr/lib/libfirst.so.1"] != "t1" || owners["/usr/lib/libbeyond.so.1"] != "" {
		t.Fatalf("truncated owners = %+v", owners)
	}

	missingOwners, missingTruncated, missingLoaded := loadDpkgOwnersBounded(filepath.Join(dir, "missing"))
	if missingOwners != nil || missingTruncated || missingLoaded {
		t.Fatalf("missing dir owners=%v truncated=%v loaded=%v", missingOwners, missingTruncated, missingLoaded)
	}
}

func TestCollectLoadedLibrariesUniquePartialReasonOrder(t *testing.T) {
	t.Parallel()
	procRoot := t.TempDir()
	root := t.TempDir()
	dev := fixtureDeviceString(t, root)
	linkSelfNamespace(t, procRoot, 999999, "mnt:[4026531840]")
	linkSelfRoot(t, procRoot, 999999, root)

	var maps strings.Builder
	fmt.Fprintf(&maps, "7f0000000000-7f0000100000 r-xp 00000000 %s 12345 /usr/lib/libmissing.so.1\n", dev)
	filler := "7f0000200000-7f0000300000 rw-p 00000000 00:00 0 [heap]\n"
	for maps.Len() <= staleLibsMaxMapsBytes {
		maps.WriteString(filler)
	}
	writeProcFixture(t, procRoot, 900, "reuse", 90001, maps.String())
	writeProcFixture(t, procRoot, 901, "steady", 90002, maps.String())
	linkProcRoot(t, procRoot, 900, root)
	linkProcRoot(t, procRoot, 901, root)

	opts := defaultLoadedLibsCollectOptions()
	opts.dpkgInfoDir = t.TempDir()
	opts.onAfterMaps = func(pid int) {
		if pid != 900 {
			return
		}
		stat := fmt.Sprintf("%d (reuse) S %s%d 0 0\n", 900, strings.Repeat("0 ", 18), uint64(90003))
		if err := os.WriteFile(filepath.Join(procRoot, "900", "stat"), []byte(stat), 0o644); err != nil {
			t.Errorf("rewrite stat: %v", err)
		}
	}
	_, err := collectLoadedLibrariesWithOptions(context.Background(), procRoot, 999999, nil, nil, nil, nil, opts)
	requirePartialStatus(t, err)
	want := "/proc maps truncated; loaded library identity check failed; process start changed during scan"
	if err.Error() != want {
		t.Fatalf("partial reason = %q, want %q", err.Error(), want)
	}
}
