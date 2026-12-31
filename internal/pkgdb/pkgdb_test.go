package pkgdb

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"hash/adler32"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

func TestPackageJSONLengths(t *testing.T) {
	check := func(v any, got int) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil || got != len(raw) {
			t.Fatalf("%T encoded length=%d, want %d for %s (err=%v)", v, got, len(raw), raw, err)
		}
	}
	values := []string{
		"", "abc-1.0+deb12", `a"b\c`, "<>&", "\x00\b\f\n\r\t\x1b\x1f\x7f",
		"Ångström 世界 🐸", "\u2028a\u2029", "\xff\xfe\ufffd\xe3\x81",
	}
	for _, s := range values {
		p := models.PackageInfo{Name: s, Version: s, Ecosystem: s, Manager: s}
		c := models.ContainerPackageInfo{ContainerID: s, ContainerName: s, Image: s, Name: s, Version: s, Ecosystem: s, Manager: s}
		check(p, PackageInfoJSONLen(p))
		check(c, ContainerPackageInfoJSONLen(c))
		p.Arch, p.Source, p.Origin, p.RPMDistroRefined = s, s, s, true
		c.Arch, c.Origin, c.ImageDigest = s, s, s
		check(p, PackageInfoJSONLen(p))
		check(c, ContainerPackageInfoJSONLen(c))
	}
	for _, p := range []models.PackageInfo{
		{},
		{Name: "a", Version: "1", Ecosystem: "Debian", Manager: "dpkg"},
		{Name: `x"y`, Version: "1<2>&3", Arch: "amd64", Ecosystem: "Red Hat", Manager: "rpm", Origin: "Rocky", RPMDistroRefined: true},
		{Name: "a", Version: "1", Arch: "", Ecosystem: "Debian", Manager: "dpkg", Source: `s\1`},
	} {
		check(p, PackageInfoJSONLen(p))
	}
	for _, c := range []models.ContainerPackageInfo{
		{},
		{ContainerID: "c", ContainerName: "n", Image: "i", Name: "a", Version: "1", Ecosystem: "Alpine", Manager: "apk"},
		{ContainerID: `c"`, ContainerName: "n\n", Image: "<i>", ImageDigest: `d\`, Name: "a", Version: "1", Arch: "all", Ecosystem: "Red Hat", Manager: "rpm", Origin: "SUSE"},
	} {
		check(c, ContainerPackageInfoJSONLen(c))
	}
	var allBytes [256]byte
	for i := range allBytes {
		allBytes[i] = byte(i)
	}
	for _, s := range []string{string(allBytes[:]), string(allBytes[:128]), "\xe2\x80\xa8", "\xe2\x80\xa9", "\xc0\xaf", "\xed\xa0\x80"} {
		p := models.PackageInfo{Name: s, Version: s, Arch: s, Ecosystem: s, Manager: s, Source: s, Origin: s, RPMDistroRefined: true}
		c := models.ContainerPackageInfo{ContainerID: s, ContainerName: s, Image: s, ImageDigest: s, Name: s, Version: s, Arch: s, Ecosystem: s, Manager: s, Origin: s}
		check(p, PackageInfoJSONLen(p))
		check(c, ContainerPackageInfoJSONLen(c))
	}
}

func TestBudgetJSONArrayBoundaries(t *testing.T) {
	p := models.PackageInfo{Name: `<lib>`, Arch: "arm64"}
	size := PackageInfoJSONLen(p)
	array, err := json.Marshal([]models.PackageInfo{p, p})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ rows, limit, want int }{
		{0, len(array), 0}, {2, size + 1, 0}, {2, size + 2, 1},
		{1, len(array), 1}, {3, len(array) - 1, 1}, {3, len(array), 2},
	} {
		b := NewBudget(tc.rows, tc.limit)
		for i := 0; i < tc.want; i++ {
			if !b.Take(size) || b.Capped() {
				t.Fatalf("%+v: rejected row %d", tc, i)
			}
		}
		if b.Take(size) || !b.Capped() || b.Take(1) {
			t.Fatalf("%+v: budget did not stay capped", tc)
		}
	}
	neg := NewBudget(1, -5)
	if neg.Take(0) || !neg.Capped() {
		t.Fatal("negative byte budget accepted row")
	}
}

func TestWalkDpkgStatus(t *testing.T) {
	good := "Package: libfoo\r\nStatus: hold  ok installed\r\nVersion: 2:1.0\r\nArchitecture: amd64\r\n" +
		"Source: foo (1)\r\nOrigin: Debian\r\nMaintainer: A <a@b>\r\n Description continuation\r\n\r\n"
	bad := "Package: dupe\nPackage: again\nStatus: install ok installed\nVersion: 1\n\n"
	removed := "Package: old\nStatus: deinstall ok config-files\n\n"
	comments := "# package db\n\n"
	var got []DpkgStanza
	malformed, stopped := WalkDpkgStatus(comments+removed+bad+good+"Package: broken\nStatus: install ok installed", func(s DpkgStanza) bool {
		got = append(got, s)
		return true
	})
	want := DpkgStanza{Name: "libfoo", Version: "2:1.0", Arch: "amd64", Source: "foo (1)", Origin: "Debian", Maintainer: "A <a@b>"}
	if !malformed || stopped || len(got) != 1 || got[0] != want {
		t.Fatalf("malformed=%v stopped=%v rows=%+v", malformed, stopped, got)
	}

	got = nil
	malformed, stopped = WalkDpkgStatus(removed+good+good+bad, func(s DpkgStanza) bool {
		got = append(got, s)
		return len(got) < 1
	})
	if malformed || !stopped || len(got) != 1 {
		t.Fatalf("stopped walk: malformed=%v stopped=%v rows=%+v", malformed, stopped, got)
	}

	for _, raw := range []string{"# only comment\n", "Package: missing-version\nStatus: install ok installed\n\n", "  orphan continuation\n"} {
		if malformed, stopped := WalkDpkgStatus(raw, func(DpkgStanza) bool { return true }); !malformed || stopped {
			t.Errorf("raw %q: malformed=%v stopped=%v", raw, malformed, stopped)
		}
	}
	if malformed, stopped := WalkDpkgStatus("", func(DpkgStanza) bool { return true }); malformed || stopped {
		t.Fatalf("empty raw: malformed=%v stopped=%v", malformed, stopped)
	}

	var imageRows []DpkgStanza
	limited := WalkImageDpkgStatus("Package: old\nPackage: foo\nStatus: hold ok installed extra\nVersion: 2\nSource: foo-src (2)\nextra\n\n", func(s DpkgStanza) bool {
		imageRows = append(imageRows, s)
		return true
	})
	if limited || len(imageRows) != 1 || imageRows[0].Name != "foo" || imageRows[0].Version != "2" || imageRows[0].Source != "foo-src (2)" {
		t.Fatalf("image row=%+v limited=%v", imageRows, limited)
	}
	if !WalkImageDpkgStatus("Package: a\nStatus: install ok installed\nVersion: 1\n\n# unconsumed", func(DpkgStanza) bool { return false }) {
		t.Fatal("unconsumed image input went unreported")
	}
	count := 0
	if WalkImageDpkgStatus("Package: a\nStatus: install ok installed\nVersion: 1\n\n", func(DpkgStanza) bool { count++; return false }) {
		t.Fatal("exact image stop reported limited")
	}
	if count != 1 {
		t.Fatalf("image visits = %d, want 1", count)
	}

	for _, tc := range []struct {
		status           string
		installed, valid bool
	}{
		{"install ok installed", true, true},
		{"hold ok installed", true, true},
		{"install ok installed extra", false, false},
		{"deinstall ok config-files", false, true},
		{"purge ok not-installed", false, true},
		{"install reinstreq half-configured", false, true},
		{"install wrong installed", false, false},
		{"remove ok installed", false, false},
		{"install ok", false, false},
		{"", false, false},
	} {
		installed, valid := ValidDpkgStatus(tc.status)
		if installed != tc.installed || valid != tc.valid {
			t.Errorf("ValidDpkgStatus(%q) = (%v, %v), want (%v, %v)", tc.status, installed, valid, tc.installed, tc.valid)
		}
	}
}

func TestWalkApkInstalled(t *testing.T) {
	good := "P:libssl3\nV:3.0-r1\nA:aarch64\no:openssl\n\n"
	bad := "P:missing-version\n\nP:dupe\nV:1\nV:2\n\nbad field\n\n"
	var got []ApkStanza
	malformed, stopped := WalkApkInstalled("# comment\n\n"+good+bad+"P:tzdata\r\nV:1", func(s ApkStanza) bool {
		got = append(got, s)
		return true
	})
	if !malformed || stopped || !slices.Equal(got, []ApkStanza{{Name: "libssl3", Version: "3.0-r1", Arch: "aarch64", Origin: "openssl"}, {Name: "tzdata", Version: "1"}}) {
		t.Fatalf("malformed=%v stopped=%v rows=%+v", malformed, stopped, got)
	}
	got = nil
	malformed, stopped = WalkApkInstalled(good+good+bad, func(s ApkStanza) bool {
		got = append(got, s)
		return len(got) < 1
	})
	if malformed || !stopped || len(got) != 1 {
		t.Fatalf("stopped walk: malformed=%v stopped=%v rows=%+v", malformed, stopped, got)
	}
	if malformed, stopped := WalkApkInstalled("", func(ApkStanza) bool { return true }); malformed || stopped {
		t.Fatalf("empty raw: malformed=%v stopped=%v", malformed, stopped)
	}
	var imageRows []ApkStanza
	limited := WalkImageApkInstalled("P:old\nP:foo\nV:2\no:foo-src\nextra\n\n", func(s ApkStanza) bool {
		imageRows = append(imageRows, s)
		return true
	})
	if limited || len(imageRows) != 1 || imageRows[0].Name != "foo" || imageRows[0].Origin != "foo-src" {
		t.Fatalf("image rows=%+v limited=%v", imageRows, limited)
	}
	if !WalkImageApkInstalled("P:a\nV:1\n\n# unconsumed", func(ApkStanza) bool { return false }) {
		t.Fatal("unconsumed image input went unreported")
	}
}

func TestWalkRPMDatabase(t *testing.T) {
	want := []RPMPackage{{Name: "OpenSSL-libs", Version: "1:3.0.7-24.el9", Arch: "x86_64"}, {Name: "tzdata", Version: "2026a-1", Arch: "noarch"}}
	for _, name := range []string{"Packages.db", "rpmdb.sqlite"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile("testdata/" + name + ".bin")
			if err != nil {
				t.Fatal(err)
			}
			var got []RPMPackage
			partial, warnings := WalkRPMDatabase("/var/lib/rpm/"+name, data, func(p RPMPackage) bool {
				got = append(got, p)
				return true
			})
			if partial || len(warnings) != 0 || !slices.Equal(got, want) {
				t.Fatalf("partial=%v warnings=%v rows=%+v", partial, warnings, got)
			}
			got = nil
			partial, warnings = WalkRPMDatabase("", data, func(p RPMPackage) bool {
				got = append(got, p)
				return true
			})
			if partial || len(warnings) != 0 || !slices.Equal(got, want) {
				t.Fatalf("inferred format: partial=%v warnings=%v rows=%+v", partial, warnings, got)
			}
			count := 0
			partial, warnings = WalkRPMDatabase(name, data, func(RPMPackage) bool { count++; return false })
			if !partial || len(warnings) == 0 || count != 1 {
				t.Fatalf("stopped walk: partial=%v warnings=%v visits=%d", partial, warnings, count)
			}
			var limited []RPMPackage
			partial, warnings = WalkRPMDatabaseLimit(name, data, 1, func(p RPMPackage) bool {
				limited = append(limited, p)
				return true
			})
			if !partial || len(warnings) == 0 || len(limited) != 1 {
				t.Fatalf("limited walk: partial=%v warnings=%v rows=%+v", partial, warnings, limited)
			}
			partial, warnings = WalkRPMDatabaseLimit(name, data, 0, func(RPMPackage) bool {
				t.Fatal("visited row with zero budget")
				return false
			})
			if !partial || len(warnings) == 0 {
				t.Fatalf("zero budget: partial=%v warnings=%v", partial, warnings)
			}
			for _, end := range []int{0, 16, 210, len(data) - 1} {
				partial, warnings = WalkRPMDatabase(name, data[:end], func(RPMPackage) bool { return true })
				if !partial || len(warnings) == 0 {
					t.Errorf("truncation at %d: partial=%v warnings=%v", end, partial, warnings)
				}
			}
			corrupt := bytes.Clone(data)
			if name == "Packages.db" {
				corrupt[len(corrupt)-12] ^= 1
			} else {
				binary.BigEndian.PutUint16(corrupt[4096+10:], 1)
			}
			got = nil
			partial, warnings = WalkRPMDatabase(name, corrupt, func(p RPMPackage) bool {
				got = append(got, p)
				return true
			})
			if !partial || len(warnings) == 0 || !slices.Equal(got, want[:1]) {
				t.Fatalf("corrupt second row: partial=%v warnings=%v rows=%+v", partial, warnings, got)
			}
			if name == "Packages.db" && !strings.Contains(warnings[0], "checksum") {
				t.Fatalf("expected checksum rejection, got %v", warnings)
			}
		})
	}
	sqliteData, err := os.ReadFile("testdata/rpmdb.sqlite.bin")
	if err != nil {
		t.Fatal(err)
	}
	wal := bytes.Clone(sqliteData)
	wal[18], wal[19] = 2, 2
	var rows []RPMPackage
	partial, warnings := WalkRPMDatabase("/var/lib/rpm/rpmdb.sqlite", wal, func(p RPMPackage) bool { rows = append(rows, p); return true })
	if !partial || len(rows) != 0 || len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "WAL") {
		t.Fatalf("WAL SQLite: partial=%v rows=%v warnings=%v", partial, rows, warnings)
	}
	partial, warnings = WalkRPMDatabase("/var/lib/rpm/Packages", []byte{0x61, 0x15, 0x06, 0}, func(RPMPackage) bool {
		t.Fatal("visited a Berkeley DB record")
		return false
	})
	if !partial || len(warnings) == 0 || !strings.Contains(warnings[0], "Berkeley") {
		t.Fatalf("BDB rejection: partial=%v warnings=%v", partial, warnings)
	}
	partial, warnings = WalkRPMDatabase("/var/lib/rpm/unknown", sqliteData, func(RPMPackage) bool { return true })
	if !partial || len(warnings) == 0 || !strings.Contains(warnings[0], "unsupported RPM database") {
		t.Fatalf("unknown path: partial=%v warnings=%v", partial, warnings)
	}
}

func TestParseRPMHeaderBounds(t *testing.T) {
	validHeader := buildRPMHeaderForTest(t, "openssl", "3.0.7", "1", "", "x86_64")
	header, ok := ParseRPMHeader(validHeader)
	if !ok || header.Name != "openssl" || header.Version != "3.0.7" || header.Package().Version != "3.0.7-1" {
		t.Fatalf("valid header = %+v ok=%v", header, ok)
	}
	unterminated := append([]byte(nil), validHeader...)
	unterminated[len(unterminated)-1] = 'x'
	if _, ok := ParseRPMHeader(unterminated); ok {
		t.Fatal("unterminated RPM string tag accepted")
	}
	badExtent := append([]byte(nil), validHeader...)
	binary.BigEndian.PutUint32(badExtent[8+12:8+16], 1<<20)
	if _, ok := ParseRPMHeader(badExtent); ok {
		t.Fatal("out-of-bounds RPM field extent accepted")
	}
	missingName := buildRPMHeaderForTest(t, "", "1.0", "1", "", "x86_64")
	if _, ok := ParseRPMHeader(missingName); ok {
		t.Fatal("RPM header without name accepted")
	}
	epochHeader := buildRPMHeaderForTest(t, "pkg", "2.0", "3", "1", "noarch")
	if pkg := mustParseRPMHeader(t, epochHeader).Package(); pkg.Name != "pkg" || pkg.Version != "1:2.0-3" || pkg.Arch != "noarch" {
		t.Fatalf("epoch package = %+v", pkg)
	}
	zeroEpoch := buildRPMHeaderForTest(t, "pkg", "2.0", "3", "0", "noarch")
	if pkg := mustParseRPMHeader(t, zeroEpoch).Package(); pkg.Version != "2.0-3" {
		t.Fatalf("zero epoch package = %+v", pkg)
	}
}

func buildRPMNDBForTest(t *testing.T, headers ...[]byte) []byte {
	t.Helper()
	const slotPage = 4096
	blobs := make([][]byte, len(headers))
	blocks := 0
	for i, hdr := range headers {
		count := (16 + len(hdr) + 12 + 15) / 16
		region := make([]byte, count*16)
		copy(region[0:4], []byte("BlbS"))
		binary.LittleEndian.PutUint32(region[4:8], uint32(i+1))
		binary.LittleEndian.PutUint32(region[8:12], 1)
		binary.LittleEndian.PutUint32(region[12:16], uint32(len(hdr)))
		copy(region[16:], hdr)
		tail := region[len(region)-12:]
		binary.LittleEndian.PutUint32(tail[0:4], adler32.Checksum(region[:len(region)-12]))
		binary.LittleEndian.PutUint32(tail[4:8], uint32(len(hdr)))
		copy(tail[8:12], []byte("BlbE"))
		blobs[i] = region
		blocks += count
	}
	data := make([]byte, slotPage+blocks*16)
	copy(data[0:4], []byte("RpmP"))
	binary.LittleEndian.PutUint32(data[8:12], uint32(len(headers)))
	binary.LittleEndian.PutUint32(data[12:16], 1)
	for off := 32; off < slotPage; off += 16 {
		copy(data[off:off+4], []byte("Slot"))
	}
	block := slotPage / 16
	for i, region := range blobs {
		slot := data[32+i*16:]
		binary.LittleEndian.PutUint32(slot[4:8], uint32(i+1))
		binary.LittleEndian.PutUint32(slot[8:12], uint32(block))
		binary.LittleEndian.PutUint32(slot[12:16], uint32(len(region)/16))
		copy(data[block*16:], region)
		block += len(region) / 16
	}
	return data
}

func zeroSQLiteRPMHeaderEpoch(data []byte, name string) bool {
	nameOff := bytes.Index(data, []byte(name))
	if nameOff < 0 {
		return false
	}
	magic := []byte{0x8e, 0xad, 0xe8, 0x01}
	magicOff := bytes.LastIndex(data[:nameOff], magic)
	if magicOff < 0 {
		return false
	}
	pos := magicOff + 8
	nindex := int(binary.BigEndian.Uint32(data[pos : pos+4]))
	hsize := int(binary.BigEndian.Uint32(data[pos+4 : pos+8]))
	indexStart := pos + 8
	storeStart := indexStart + nindex*16
	for i := 0; i < nindex; i++ {
		entry := data[indexStart+i*16 : indexStart+(i+1)*16]
		tag := binary.BigEndian.Uint32(entry[0:4])
		typ := binary.BigEndian.Uint32(entry[4:8])
		off := int(binary.BigEndian.Uint32(entry[8:12]))
		if tag == 1003 && typ == 4 && off+4 <= hsize {
			for j := 0; j < 4; j++ {
				data[storeStart+off+j] = 0
			}
			return true
		}
	}
	return false
}

func TestWalkRPMSanitizedHeaderWarnsPartial(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header func(*testing.T) []byte
		patch  func([]byte) bool
	}{
		{
			name:   "control name",
			header: func(t *testing.T) []byte { return buildRPMHeaderForTest(t, "\x01\x02", "1.0", "1", "", "x86_64") },
			patch: func(data []byte) bool {
				off := bytes.Index(data, []byte("OpenSSL-libs"))
				if off < 0 {
					return false
				}
				for i := 0; i < len("OpenSSL-libs"); i++ {
					data[off+i] = 0x01
				}
				return true
			},
		},
		{
			name:   "control version with release and epoch",
			header: func(t *testing.T) []byte { return buildRPMHeaderForTest(t, "pkg", "\x01\x02", "1.el9", "2", "x86_64") },
			patch: func(data []byte) bool {
				ver := bytes.Index(data, []byte("3.0.7"))
				if ver < 0 {
					return false
				}
				for i := 0; i < len("3.0.7"); i++ {
					data[ver+i] = 0x01
				}
				return true
			},
		},
	} {
		t.Run(tc.name+"/ndb", func(t *testing.T) {
			var rows []RPMPackage
			partial, warnings := WalkRPMDatabase("Packages.db", buildRPMNDBForTest(t, tc.header(t)), func(pkg RPMPackage) bool {
				rows = append(rows, pkg)
				return true
			})
			if !partial || len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "invalid name or version") || len(rows) != 0 {
				t.Fatalf("NDB sanitized header: partial=%v warnings=%v rows=%+v", partial, warnings, rows)
			}
		})
		t.Run(tc.name+"/sqlite", func(t *testing.T) {
			raw, err := os.ReadFile("testdata/rpmdb.sqlite.bin")
			if err != nil {
				t.Fatal(err)
			}
			data := bytes.Clone(raw)
			if !tc.patch(data) {
				t.Fatal("fixture patch target not found")
			}
			var rows []RPMPackage
			partial, warnings := WalkRPMDatabase("/var/lib/rpm/rpmdb.sqlite", data, func(pkg RPMPackage) bool {
				rows = append(rows, pkg)
				return true
			})
			if !partial || len(warnings) == 0 || !strings.Contains(strings.Join(warnings, " "), "invalid name or version") || len(rows) != 1 || rows[0].Name != "tzdata" {
				t.Fatalf("SQLite sanitized header: partial=%v warnings=%v rows=%+v", partial, warnings, rows)
			}
		})
	}
}

func mustParseRPMHeader(t *testing.T, data []byte) RPMHeader {
	t.Helper()
	header, ok := ParseRPMHeader(data)
	if !ok {
		t.Fatal("RPM header rejected")
	}
	return header
}

func TestParseOSRelease(t *testing.T) {
	for _, tc := range []struct{ raw, distro, version string }{
		{"# ID=comment\nID_LIKE=ubuntu\nVERSION=ignored\n", "", ""},
		{" ID = 'Fedora' \r\nVERSION_ID=\"42\"\r\n", "fedora", "42"},
		{"ID=first\nID=alpine\nVERSION_ID='v3.20'", "alpine", "v3.20"},
		{"ID=\"A\\$B\"\nVERSION_ID=\"a\\\"b\\\\c\\`d\"", "a$b", "a\"b\\c`d"},
		{"ID=de\x00bian\nVERSION_ID=" + strings.Repeat("a", 63) + "ä", "debian", strings.Repeat("a", 63)},
		{"PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\nVERSION_ID=\"24.04\"\n", "ubuntu", "24.04"},
	} {
		if d, v := ParseOSRelease(tc.raw); d != tc.distro || v != tc.version {
			t.Errorf("%q: got %q %q, want %q %q", tc.raw, d, v, tc.distro, tc.version)
		}
	}
	if got := SanitizeText(" a\x00b\tc ", 64); got != "abc" {
		t.Fatalf("SanitizeText = %q, want abc", got)
	}
	if got := SanitizeText("a\x01b", 0); got != "ab" {
		t.Fatalf("SanitizeText unlimited = %q, want ab", got)
	}
}

func buildRPMHeaderForTest(t *testing.T, name, version, release, epoch, arch string) []byte {
	t.Helper()
	type tagData struct {
		tag  uint32
		typ  uint32
		data []byte
	}
	tags := []tagData{
		{1000, 6, append([]byte(name), 0)},
		{1001, 6, append([]byte(version), 0)},
		{1002, 6, append([]byte(release), 0)},
		{1022, 6, append([]byte(arch), 0)},
	}
	if epoch != "" {
		var e uint32
		for _, c := range epoch {
			e = e*10 + uint32(c-'0')
		}
		buf := make([]byte, 4)
		binary.BigEndian.PutUint32(buf, e)
		tags = append(tags, tagData{1003, 4, buf})
	}
	var store []byte
	index := make([]byte, 0, len(tags)*16)
	for _, tag := range tags {
		entry := make([]byte, 16)
		binary.BigEndian.PutUint32(entry[0:4], tag.tag)
		binary.BigEndian.PutUint32(entry[4:8], tag.typ)
		binary.BigEndian.PutUint32(entry[8:12], uint32(len(store)))
		binary.BigEndian.PutUint32(entry[12:16], 1)
		index = append(index, entry...)
		store = append(store, tag.data...)
	}
	out := make([]byte, 0, 16+len(index)+len(store))
	out = append(out, 0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0)
	nindex := make([]byte, 4)
	binary.BigEndian.PutUint32(nindex, uint32(len(tags)))
	out = append(out, nindex...)
	hsize := make([]byte, 4)
	binary.BigEndian.PutUint32(hsize, uint32(len(store)))
	out = append(out, hsize...)
	out = append(out, index...)
	out = append(out, store...)
	return out
}
