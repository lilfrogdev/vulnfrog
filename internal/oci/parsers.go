package oci

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

type sourceKind int

const (
	sourceUnknown sourceKind = iota
	sourceOSRelease
	sourceDpkgStatus
	sourceDpkgStatusD
	sourceApkInstalled
	sourceRpmDB
	sourceGoMod
	sourcePackageLock
	sourceRequirements
	sourceDistMetadata
	sourceEggMetadata
)

const (
	maxELFSectionHeaders          = 4096
	maxELFProgramHeaders          = 256
	maxELFStrTabBytes             = 4 << 20
	maxELFSectionNameBytes        = 256 << 10
	maxELFSectionDataBytes        = 64 << 20
	maxELFCompressedSectionBytes  = 16 << 20
	maxELFUncompressedSectionSize = 64 << 20
	maxELFUncompressedTotalBytes  = 64 << 20
)

type packageBudget struct {
	remaining int
	limited   bool
}

func newPackageBudget(remaining int) *packageBudget {
	if remaining < 0 {
		remaining = 0
	}
	return &packageBudget{remaining: remaining}
}

func (b *packageBudget) take() bool {
	if b.remaining <= 0 {
		b.limited = true
		return false
	}
	b.remaining--
	return true
}

func nextTextLine(text string, pos int) (string, int) {
	if idx := strings.IndexByte(text[pos:], '\n'); idx >= 0 {
		return text[pos : pos+idx], pos + idx + 1
	}
	return text[pos:], len(text)
}

func trimmedRemainder(text string, pos int) bool {
	return strings.TrimSpace(text[pos:]) != ""
}

func classifyPath(path string) sourceKind {
	switch path {
	case "/etc/os-release", "/usr/lib/os-release":
		return sourceOSRelease
	case "/var/lib/dpkg/status":
		return sourceDpkgStatus
	case "/lib/apk/db/installed", "/usr/lib/apk/db/installed":
		return sourceApkInstalled
	case "/var/lib/rpm/Packages.db", "/usr/lib/sysimage/rpm/Packages.db",
		"/var/lib/rpm/rpmdb.sqlite", "/usr/lib/sysimage/rpm/rpmdb.sqlite",
		"/var/lib/rpm/Packages", "/usr/lib/sysimage/rpm/Packages":
		return sourceRpmDB
	}
	if strings.HasPrefix(path, "/var/lib/dpkg/status.d/") {
		rest := strings.TrimPrefix(path, "/var/lib/dpkg/status.d/")
		if rest != "" && !strings.Contains(rest, "/") {
			return sourceDpkgStatusD
		}
	}
	base := pathBase(path)
	parent := pathParentBase(path)
	switch {
	case base == "go.mod":
		return sourceGoMod
	case base == "package-lock.json":
		return sourcePackageLock
	case base == "requirements.txt":
		return sourceRequirements
	case base == "METADATA" && strings.HasSuffix(parent, ".dist-info"):
		return sourceDistMetadata
	case base == "PKG-INFO" && strings.HasSuffix(parent, ".egg-info"):
		return sourceEggMetadata
	}
	return sourceUnknown
}

func pathBase(p string) string {
	p = strings.TrimRight(p, "/")
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return p
	}
	return p[idx+1:]
}

func pathParentBase(p string) string {
	p = strings.TrimRight(p, "/")
	idx := strings.LastIndex(p, "/")
	if idx <= 0 {
		return ""
	}
	return pathBase(p[:idx])
}

func isPackageDBKind(kind sourceKind) bool {
	switch kind {
	case sourceDpkgStatus, sourceDpkgStatusD, sourceApkInstalled, sourceRpmDB:
		return true
	}
	return false
}

func sanitizeText(s string, max int) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	s = b.String()
	if max > 0 && len(s) > max {
		s = s[:max]
		for len(s) > 0 && !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
	}
	return strings.Clone(strings.TrimSpace(s))
}

func parseOSRelease(data []byte) (string, string) {
	distro := ""
	version := ""
	for rawLine := range strings.SplitSeq(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if len(value) >= 2 && ((value[0] == '"' && value[len(value)-1] == '"') || (value[0] == '\'' && value[len(value)-1] == '\'')) {
			value = value[1 : len(value)-1]
			value = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`").Replace(value)
		}
		switch key {
		case "ID":
			distro = strings.ToLower(sanitizeText(strings.Clone(value), 64))
		case "VERSION_ID":
			version = sanitizeText(strings.Clone(value), 64)
		}
	}
	return distro, version
}

type dpkgFields struct {
	name, status, version, arch, source, origin, maintainer string
}

func parseDpkgStatusFile(data []byte, location string) []ImagePackage {
	pkgs, _ := parseDpkgStatusFileBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parseDpkgStatusFileBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	budget := newPackageBudget(remaining)
	var out []ImagePackage
	seen := map[string]struct{}{}
	var current dpkgFields
	seenStanza := false
	stop := false
	flush := func() {
		if seenStanza {
			if pkg, ok := dpkgPackageFromFields(current, location); ok {
				key := pkg.Name + "\x00" + pkg.Version + "\x00" + pkg.Arch
				if _, dup := seen[key]; !dup {
					if !budget.take() {
						stop = true
					} else {
						seen[key] = struct{}{}
						out = append(out, pkg)
					}
				}
			}
		}
		current = dpkgFields{}
		seenStanza = false
	}
	text := string(data)
	for pos := 0; pos < len(text); {
		if budget.remaining <= 0 {
			if trimmedRemainder(text, pos) {
				budget.limited = true
			}
			break
		}
		rawLine, next := nextTextLine(text, pos)
		pos = next
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			if stop {
				break
			}
			continue
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		seenStanza = true
		switch strings.TrimSpace(key) {
		case "Package":
			current.name = strings.Clone(strings.TrimSpace(value))
		case "Status":
			current.status = strings.Clone(strings.TrimSpace(value))
		case "Version":
			current.version = strings.Clone(strings.TrimSpace(value))
		case "Architecture":
			current.arch = strings.Clone(strings.TrimSpace(value))
		case "Source":
			current.source = strings.Clone(strings.TrimSpace(value))
		case "Origin":
			current.origin = strings.Clone(strings.TrimSpace(value))
		case "Maintainer":
			current.maintainer = strings.Clone(strings.TrimSpace(value))
		}
	}
	if !stop {
		flush()
	}
	return out, budget.limited
}

func dpkgPackageFromFields(f dpkgFields, location string) (ImagePackage, bool) {
	name := sanitizeText(f.name, 256)
	version := sanitizeText(f.version, 256)
	if name == "" || version == "" {
		return ImagePackage{}, false
	}
	fields := strings.Fields(f.status)
	if len(fields) < 3 {
		return ImagePackage{}, false
	}
	if (fields[0] != "install" && fields[0] != "hold") || fields[1] != "ok" || fields[2] != "installed" {
		return ImagePackage{}, false
	}
	arch := sanitizeText(f.arch, 64)
	source := sanitizeText(f.source, 256)
	if idx := strings.Index(source, " ("); idx >= 0 {
		source = strings.TrimSpace(source[:idx])
	}
	origin := sanitizeText(f.origin, 128)
	maintainer := strings.TrimSpace(f.maintainer)
	ecosystem := "Debian"
	pkgOrigin := origin
	if vendor := models.ThirdPartyDebVendor(version, origin, maintainer); vendor != "" {
		ecosystem = models.EcosystemThirdParty
		if vendor != models.EcosystemThirdParty {
			pkgOrigin = sanitizeText(vendor, 128)
		}
	} else {
		lowerOrigin := strings.ToLower(origin)
		lowerVersion := strings.ToLower(version)
		lowerMaintainer := strings.ToLower(maintainer)
		if strings.HasPrefix(lowerOrigin, "ubuntu") || strings.Contains(lowerVersion, "ubuntu") || strings.Contains(lowerMaintainer, "ubuntu") {
			ecosystem = "Ubuntu"
		}
	}
	return ImagePackage{
		Name:      name,
		Version:   version,
		Arch:      arch,
		Ecosystem: ecosystem,
		Manager:   "dpkg",
		Source:    source,
		Origin:    pkgOrigin,
		Location:  location,
	}, true
}

func parseApkInstalled(data []byte, location string) []ImagePackage {
	pkgs, _ := parseApkInstalledBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parseApkInstalledBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	budget := newPackageBudget(remaining)
	var out []ImagePackage
	seen := map[string]struct{}{}
	var name, version, arch, origin string
	seenStanza := false
	stop := false
	flush := func() {
		if seenStanza {
			n := sanitizeText(name, 256)
			v := sanitizeText(version, 256)
			if n != "" && v != "" {
				key := n + "\x00" + v + "\x00" + arch
				if _, dup := seen[key]; !dup {
					if !budget.take() {
						stop = true
					} else {
						seen[key] = struct{}{}
						out = append(out, ImagePackage{
							Name:      n,
							Version:   v,
							Arch:      sanitizeText(arch, 64),
							Ecosystem: "Alpine",
							Manager:   "apk",
							Origin:    sanitizeText(origin, 128),
							Location:  location,
						})
					}
				}
			}
		}
		name, version, arch, origin = "", "", "", ""
		seenStanza = false
	}
	text := string(data)
	for pos := 0; pos < len(text); {
		if budget.remaining <= 0 {
			if trimmedRemainder(text, pos) {
				budget.limited = true
			}
			break
		}
		rawLine, next := nextTextLine(text, pos)
		pos = next
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			flush()
			if stop {
				break
			}
			continue
		}
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if len(line) < 2 || line[1] != ':' {
			seenStanza = true
			continue
		}
		seenStanza = true
		value := strings.TrimSpace(line[2:])
		switch line[0] {
		case 'P':
			name = strings.Clone(value)
		case 'V':
			version = strings.Clone(value)
		case 'A':
			arch = strings.Clone(value)
		case 'o':
			origin = strings.Clone(value)
		}
	}
	if !stop {
		flush()
	}
	return out, budget.limited
}

func parseGoMod(data []byte, location string) []ImagePackage {
	pkgs, _ := parseGoModBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parseGoModBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	budget := newPackageBudget(remaining)
	var out []ImagePackage
	seen := map[string]struct{}{}
	inRequire := false
	add := func(rawPath, rawVersion string) bool {
		modPath := strings.Trim(strings.TrimSpace(rawPath), `"`)
		version := strings.Trim(strings.TrimSpace(rawVersion), `"`)
		modPath = sanitizeText(strings.Clone(modPath), 512)
		version = sanitizeText(strings.Clone(version), 128)
		if modPath == "" || version == "" || version == "(" || version == ")" {
			return true
		}
		key := modPath + "\x00" + version
		if _, dup := seen[key]; dup {
			return true
		}
		if !budget.take() {
			return false
		}
		seen[key] = struct{}{}
		out = append(out, ImagePackage{
			Name:      modPath,
			Version:   version,
			Ecosystem: "Go",
			Manager:   "gomod",
			Location:  location,
		})
		return true
	}
	text := string(data)
	for pos := 0; pos < len(text); {
		if budget.remaining <= 0 {
			budget.limited = remainingGoModHasPackage(text[pos:], inRequire)
			break
		}
		rawLine, next := nextTextLine(text, pos)
		pos = next
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if !add(fields[0], fields[1]) {
					return out, budget.limited
				}
			}
			continue
		}
		if line == "require (" {
			inRequire = true
			continue
		}
		if strings.HasPrefix(line, "require ") || strings.HasPrefix(line, "require\t") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				if !add(fields[1], fields[2]) {
					return out, budget.limited
				}
			}
		}
	}
	return out, budget.limited
}

func remainingGoModHasPackage(text string, inRequire bool) bool {
	for rawLine := range strings.SplitSeq(text, "\n") {
		line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			if len(strings.Fields(line)) >= 2 {
				return true
			}
			continue
		}
		if line == "require (" {
			inRequire = true
			continue
		}
		if strings.HasPrefix(line, "require ") || strings.HasPrefix(line, "require\t") {
			if len(strings.Fields(line)) >= 3 {
				return true
			}
		}
	}
	return false
}

const (
	maxPackageLockNameBytes    = 256
	maxPackageLockVersionBytes = 128
	maxPackageLockSortKeyBytes = 512
)

type packageLockEntry struct {
	pkg     ImagePackage
	sortKey string
}

type packageLockParseState struct {
	budget   *packageBudget
	location string
	out      []packageLockEntry
	seen     map[string]struct{}
	limitHit bool
	depthHit bool
}

var (
	errPackageLockStop   = errors.New("package-lock stream stopped")
	errPackageLockFormat = errors.New("package-lock stream is malformed")
)

func (st *packageLockParseState) add(rawName, rawVersion, sortKey string) bool {
	name := sanitizeText(strings.Clone(rawName), maxPackageLockNameBytes)
	version := sanitizeText(strings.Clone(rawVersion), maxPackageLockVersionBytes)
	if name == "" || version == "" {
		return true
	}
	key := name + "\x00" + version
	if _, dup := st.seen[key]; dup {
		return true
	}
	if !st.budget.take() {
		return false
	}
	st.seen[key] = struct{}{}
	st.out = append(st.out, packageLockEntry{
		pkg: ImagePackage{
			Name:      name,
			Version:   version,
			Ecosystem: "npm",
			Manager:   "npm",
			Location:  st.location,
		},
		sortKey: sanitizeText(sortKey, maxPackageLockSortKeyBytes),
	})
	return true
}

func boundedPackageLockSortKey(prefix, segment string) string {
	if prefix == "" {
		return strings.Clone(segment)
	}
	if len(prefix) >= maxPackageLockSortKeyBytes {
		return strings.Clone(prefix[:maxPackageLockSortKeyBytes])
	}
	remaining := maxPackageLockSortKeyBytes - len(prefix) - 1
	if remaining <= 0 {
		return strings.Clone(prefix)
	}
	if len(segment) > remaining {
		segment = segment[:remaining]
		for len(segment) > 0 && !utf8.ValidString(segment) {
			segment = segment[:len(segment)-1]
		}
	}
	if segment == "" {
		return strings.Clone(prefix)
	}
	return strings.Clone(prefix + "\x00" + segment)
}

func parsePackageLock(data []byte, location string) []ImagePackage {
	pkgs, _ := parsePackageLockBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parsePackageLockBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	pkgs, limitHit, warnings := parsePackageLockBudgetDetailed(data, location, remaining)
	return pkgs, limitHit || len(warnings) > 0
}

func parsePackageLockBudgetDetailed(data []byte, location string, remaining int) ([]ImagePackage, bool, []string) {
	if remaining <= 0 {
		if len(bytes.TrimSpace(data)) > 0 {
			return nil, true, nil
		}
		return nil, false, nil
	}
	initialRemaining := remaining
	st := &packageLockParseState{
		budget:   newPackageBudget(initialRemaining),
		location: location,
		seen:     map[string]struct{}{},
	}
	var warnings []string
	addWarning := func(msg string) {
		for _, existing := range warnings {
			if existing == msg {
				return
			}
		}
		if len(warnings) < 16 {
			warnings = append(warnings, msg)
		}
	}
	const (
		malformedMessage = "package-lock.json is malformed; some packages may have been skipped"
		depthMessage     = "package-lock.json dependency nesting exceeds 32; deeper packages were skipped"
	)
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		addWarning(malformedMessage)
		return nil, false, warnings
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		addWarning(malformedMessage)
		return nil, false, warnings
	}
	chosenPackages := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			addWarning(malformedMessage)
			return finalizePackageLock(st), st.limitHit, warnings
		}
		key, ok := keyTok.(string)
		if !ok {
			addWarning(malformedMessage)
			return finalizePackageLock(st), st.limitHit, warnings
		}
		switch key {
		case "packages":
			if chosenPackages {
				if err := skipJSONValue(dec); err != nil {
					addWarning(malformedMessage)
					return finalizePackageLock(st), st.limitHit, warnings
				}
				continue
			}
			prevOut := st.out
			prevSeen := st.seen
			prevBudget := st.budget
			prevLimit := st.limitHit
			st.out = nil
			st.seen = map[string]struct{}{}
			st.budget = newPackageBudget(initialRemaining)
			st.limitHit = false
			hadEntries, err := st.parsePackagesObject(dec)
			if err != nil {
				if errors.Is(err, errPackageLockStop) && st.limitHit {
					return finalizePackageLock(st), true, warnings
				}
				addWarning(malformedMessage)
				return finalizePackageLock(st), st.limitHit, warnings
			}
			if hadEntries {
				chosenPackages = true
				continue
			}
			st.out, st.seen, st.budget, st.limitHit = prevOut, prevSeen, prevBudget, prevLimit
		case "dependencies":
			if chosenPackages {
				if err := skipJSONValue(dec); err != nil {
					addWarning(malformedMessage)
					return finalizePackageLock(st), st.limitHit, warnings
				}
				continue
			}
			if err := st.parseDependenciesObject(dec, 1, ""); err != nil {
				if errors.Is(err, errPackageLockStop) {
					if st.depthHit {
						addWarning(depthMessage)
					}
					return finalizePackageLock(st), st.limitHit, warnings
				}
				addWarning(malformedMessage)
				return finalizePackageLock(st), st.limitHit, warnings
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				addWarning(malformedMessage)
				return finalizePackageLock(st), st.limitHit, warnings
			}
		}
	}
	tok, err = dec.Token()
	if err != nil {
		addWarning(malformedMessage)
		return finalizePackageLock(st), st.limitHit, warnings
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		addWarning(malformedMessage)
		return finalizePackageLock(st), st.limitHit, warnings
	}
	if _, err := dec.Token(); err != io.EOF {
		addWarning(malformedMessage)
	}
	return finalizePackageLock(st), st.limitHit, warnings
}

func finalizePackageLock(st *packageLockParseState) []ImagePackage {
	if len(st.out) == 0 {
		return nil
	}
	sort.SliceStable(st.out, func(i, j int) bool {
		return st.out[i].sortKey < st.out[j].sortKey
	})
	out := make([]ImagePackage, len(st.out))
	for i := range st.out {
		out[i] = st.out[i].pkg
	}
	return out
}

func (st *packageLockParseState) parsePackagesObject(dec *json.Decoder) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return false, errPackageLockFormat
	}
	hadEntries := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return hadEntries, err
		}
		key, ok := keyTok.(string)
		if !ok {
			return hadEntries, errPackageLockFormat
		}
		hadEntries = true
		var entry struct {
			name    string
			version string
			link    bool
		}
		if err := parseNPMLockPackageObject(dec, &entry); err != nil {
			return hadEntries, err
		}
		if key != "" && !entry.link {
			name := entry.name
			if name == "" {
				if idx := strings.LastIndex(key, "node_modules/"); idx >= 0 {
					name = key[idx+len("node_modules/"):]
				}
			}
			if strings.Contains(name, "/node_modules/") {
				if idx := strings.LastIndex(name, "node_modules/"); idx >= 0 {
					name = name[idx+len("node_modules/"):]
				}
			}
			if name != "" {
				if !st.add(name, entry.version, key) {
					st.limitHit = true
					return hadEntries, errPackageLockStop
				}
			}
		}
		if st.budget.remaining <= 0 {
			if dec.More() {
				st.limitHit = true
				return hadEntries, errPackageLockStop
			}
			tok, err := dec.Token()
			if err != nil {
				return hadEntries, err
			}
			if delim, ok := tok.(json.Delim); !ok || delim != '}' {
				return hadEntries, errPackageLockFormat
			}
			return hadEntries, nil
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return hadEntries, err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return hadEntries, errPackageLockFormat
	}
	return hadEntries, nil
}

func parseNPMLockPackageObject(dec *json.Decoder, out *struct {
	name    string
	version string
	link    bool
}) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errPackageLockFormat
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errPackageLockFormat
		}
		switch key {
		case "name":
			value, err := decodeJSONString(dec)
			if err != nil {
				return err
			}
			out.name = value
		case "version":
			value, err := decodeJSONString(dec)
			if err != nil {
				return err
			}
			out.version = value
		case "link":
			value, err := decodeJSONBool(dec)
			if err != nil {
				return err
			}
			out.link = value
		default:
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return errPackageLockFormat
	}
	return nil
}

func (st *packageLockParseState) parseDependenciesObject(dec *json.Decoder, depth int, sortPrefix string) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errPackageLockFormat
	}
	if depth > 32 {
		st.depthHit = true
		return errPackageLockStop
	}
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		name, ok := keyTok.(string)
		if !ok {
			return errPackageLockFormat
		}
		segment := sanitizeText(strings.Clone(name), maxPackageLockNameBytes)
		sortKey := boundedPackageLockSortKey(sortPrefix, segment)
		if err := st.parseDependencyEntry(dec, segment, sortKey, depth); err != nil {
			return err
		}
		if st.budget.remaining <= 0 {
			if dec.More() {
				st.limitHit = true
				return errPackageLockStop
			}
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if delim, ok := tok.(json.Delim); !ok || delim != '}' {
				return errPackageLockFormat
			}
			return nil
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return errPackageLockFormat
	}
	return nil
}

func (st *packageLockParseState) parseDependencyEntry(dec *json.Decoder, name, sortKey string, depth int) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return errPackageLockFormat
	}
	added := false
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := keyTok.(string)
		if !ok {
			return errPackageLockFormat
		}
		switch key {
		case "version":
			version, err := decodeJSONString(dec)
			if err != nil {
				return err
			}
			if !added {
				if !st.add(name, version, sortKey) {
					st.limitHit = true
					return errPackageLockStop
				}
				added = true
			}
		case "dependencies":
			if st.budget.remaining <= 0 {
				tok, err := dec.Token()
				if err != nil {
					return err
				}
				if delim, ok := tok.(json.Delim); !ok || delim != '{' {
					return errPackageLockFormat
				}
				if dec.More() {
					st.limitHit = true
					return errPackageLockStop
				}
				tok, err = dec.Token()
				if err != nil {
					return err
				}
				if delim, ok := tok.(json.Delim); !ok || delim != '}' {
					return errPackageLockFormat
				}
				continue
			}
			if err := st.parseDependenciesObject(dec, depth+1, sortKey); err != nil {
				return err
			}
		default:
			if err := skipJSONValue(dec); err != nil {
				return err
			}
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return err
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '}' {
		return errPackageLockFormat
	}
	return nil
}

func decodeJSONString(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", err
	}
	if tok == nil {
		return "", nil
	}
	value, ok := tok.(string)
	if !ok {
		return "", errPackageLockFormat
	}
	return value, nil
}

func decodeJSONBool(dec *json.Decoder) (bool, error) {
	tok, err := dec.Token()
	if err != nil {
		return false, err
	}
	if tok == nil {
		return false, nil
	}
	value, ok := tok.(bool)
	if !ok {
		return false, errPackageLockFormat
	}
	return value, nil
}

func skipJSONValue(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{', '[':
		depth := 1
		for depth > 0 {
			tok, err := dec.Token()
			if err != nil {
				return err
			}
			if d, ok := tok.(json.Delim); ok {
				switch d {
				case '{', '[':
					depth++
				case '}', ']':
					depth--
				}
			}
		}
	default:
		return errPackageLockFormat
	}
	return nil
}

func parseRequirements(data []byte, location string) []ImagePackage {
	pkgs, _ := parseRequirementsBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parseRequirementsBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	budget := newPackageBudget(remaining)
	var out []ImagePackage
	seen := map[string]struct{}{}
	text := string(data)
	for pos := 0; pos < len(text); {
		if budget.remaining <= 0 {
			budget.limited = remainingRequirementsHasPackage(text[pos:])
			break
		}
		rawLine, next := nextTextLine(text, pos)
		pos = next
		line := strings.TrimRight(rawLine, "\r")
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "://") {
			continue
		}
		eq := strings.Index(line, "==")
		if eq <= 0 {
			continue
		}
		if eq > 0 {
			prev := line[eq-1]
			if prev == '!' || prev == '<' || prev == '>' || prev == '~' || prev == '^' || prev == '=' {
				continue
			}
		}
		name := strings.TrimSpace(line[:eq])
		version := line[eq+2:]
		if strings.HasPrefix(version, "=") {
			version = version[1:]
		}
		version = strings.TrimSpace(version)
		if idx := strings.IndexAny(version, " \t"); idx >= 0 {
			version = version[:idx]
		}
		if name == "" || version == "" || strings.ContainsAny(version, ",*<>!~=") {
			continue
		}
		if bracket := strings.Index(name, "["); bracket >= 0 {
			if !strings.HasSuffix(name, "]") {
				continue
			}
			name = strings.TrimSpace(name[:bracket])
		}
		if strings.ContainsAny(name, " \t,;<>!=~") {
			continue
		}
		name = sanitizeText(strings.Clone(name), 256)
		version = sanitizeText(strings.Clone(version), 128)
		if name == "" || version == "" {
			continue
		}
		key := name + "\x00" + version
		if _, dup := seen[key]; dup {
			continue
		}
		if !budget.take() {
			return out, budget.limited
		}
		seen[key] = struct{}{}
		out = append(out, ImagePackage{
			Name:      name,
			Version:   version,
			Ecosystem: "PyPI",
			Manager:   "pip",
			Location:  location,
		})
	}
	return out, budget.limited
}

func remainingRequirementsHasPackage(text string) bool {
	for rawLine := range strings.SplitSeq(text, "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if strings.Contains(line, "://") {
			continue
		}
		eq := strings.Index(line, "==")
		if eq <= 0 {
			continue
		}
		if prev := line[eq-1]; prev == '!' || prev == '<' || prev == '>' || prev == '~' || prev == '^' || prev == '=' {
			continue
		}
		return true
	}
	return false
}

func parseDistMetadata(data []byte, location string) []ImagePackage {
	pkgs, _ := parseDistMetadataBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parseDistMetadataBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	budget := newPackageBudget(remaining)
	name := ""
	version := ""
	text := string(data)
	for pos := 0; pos < len(text); {
		if budget.remaining <= 0 {
			if trimmedRemainder(text, pos) {
				budget.limited = true
			}
			break
		}
		rawLine, next := nextTextLine(text, pos)
		pos = next
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "name":
			if name == "" {
				name = strings.Clone(strings.TrimSpace(value))
			}
		case "version":
			if version == "" {
				version = strings.Clone(strings.TrimSpace(value))
			}
		}
	}
	name = sanitizeText(name, 256)
	version = sanitizeText(version, 128)
	if name == "" || version == "" {
		return nil, budget.limited
	}
	if budget.remaining <= 0 {
		budget.limited = true
		return nil, true
	}
	if !budget.take() {
		return nil, true
	}
	return []ImagePackage{{
		Name:      name,
		Version:   version,
		Ecosystem: "PyPI",
		Manager:   "pip",
		Location:  location,
	}}, false
}

func jsonDepthAtMost(raw []byte, maxDepth int) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return false
				}
			case '}', ']':
				depth--
			}
		}
	}
}

func parseGoELF(data []byte, location string) []ImagePackage {
	pkgs, _ := parseGoELFWithBudget(data, location, int(^uint(0)>>1))
	return pkgs
}

func parseGoELFWithBudget(data []byte, location string, remaining int) ([]ImagePackage, bool) {
	budget := newPackageBudget(remaining)
	if len(data) == 0 {
		return nil, false
	}
	if err := prevalidateELF(bytes.NewReader(data), int64(len(data))); err != nil {
		return nil, false
	}
	info, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	var out []ImagePackage
	seen := map[string]struct{}{}
	add := func(rawName, rawVersion string) bool {
		name := sanitizeText(strings.Clone(rawName), 512)
		version := sanitizeText(strings.Clone(rawVersion), 128)
		if name == "" || version == "" || version == "(devel)" {
			return true
		}
		key := name + "\x00" + version
		if _, dup := seen[key]; dup {
			return true
		}
		if !budget.take() {
			return false
		}
		seen[key] = struct{}{}
		out = append(out, ImagePackage{
			Name:      name,
			Version:   version,
			Ecosystem: "Go",
			Manager:   "gobinary",
			Location:  location,
		})
		return true
	}
	if info.Main.Path != "" {
		if !add(info.Main.Path, info.Main.Version) {
			return out, budget.limited
		}
	}
	for _, mod := range info.Deps {
		if mod == nil {
			continue
		}
		name, version := mod.Path, mod.Version
		if mod.Replace != nil && mod.Replace.Path != "" {
			if mod.Replace.Version != "" && mod.Replace.Version != "(devel)" {
				name, version = mod.Replace.Path, mod.Replace.Version
			}
		}
		if !add(name, version) {
			return out, budget.limited
		}
	}
	return out, budget.limited
}

func prevalidateELF(r io.ReaderAt, size int64) error {
	if size < 16 {
		return errors.New("ELF file too small")
	}
	if size > 64<<20 {
		return errors.New("ELF file exceeds size cap")
	}
	var ident [16]byte
	if _, err := r.ReadAt(ident[:], 0); err != nil {
		return err
	}
	if !bytes.Equal(ident[:4], []byte{0x7f, 'E', 'L', 'F'}) {
		return errors.New("not an ELF file")
	}
	class := ident[4]
	data := ident[5]
	if class != 1 && class != 2 {
		return errors.New("invalid ELF class")
	}
	var bo binary.ByteOrder
	switch data {
	case 1:
		bo = binary.LittleEndian
	case 2:
		bo = binary.BigEndian
	default:
		return errors.New("invalid ELF endianness")
	}
	hdrSize := int64(52)
	expectedPhentsize := uint16(32)
	expectedShentsize := uint16(40)
	if class == 2 {
		hdrSize = 64
		expectedPhentsize = 56
		expectedShentsize = 64
	}
	if size < hdrSize {
		return errors.New("truncated ELF header")
	}
	var hdr [64]byte
	if _, err := r.ReadAt(hdr[:hdrSize], 0); err != nil {
		return err
	}
	var phoff, shoff uint64
	var phentsize, phnum, shentsize, shnum, shstrndx uint16
	if class == 2 {
		phoff = bo.Uint64(hdr[32:40])
		shoff = bo.Uint64(hdr[40:48])
		phentsize = bo.Uint16(hdr[54:56])
		phnum = bo.Uint16(hdr[56:58])
		shentsize = bo.Uint16(hdr[58:60])
		shnum = bo.Uint16(hdr[60:62])
		shstrndx = bo.Uint16(hdr[62:64])
	} else {
		phoff = uint64(bo.Uint32(hdr[28:32]))
		shoff = uint64(bo.Uint32(hdr[32:36]))
		phentsize = bo.Uint16(hdr[42:44])
		phnum = bo.Uint16(hdr[44:46])
		shentsize = bo.Uint16(hdr[46:48])
		shnum = bo.Uint16(hdr[48:50])
		shstrndx = bo.Uint16(hdr[50:52])
	}
	if shnum > maxELFSectionHeaders || phnum > maxELFProgramHeaders {
		return errors.New("ELF header table count out of bounds")
	}
	if phnum > 0 {
		if phoff == 0 || phentsize != expectedPhentsize || !elfTableWithinBounds(phoff, uint64(phnum), uint64(phentsize), uint64(size)) {
			return errors.New("ELF program header table out of bounds")
		}
	} else if phoff != 0 && phoff > uint64(size) {
		return errors.New("ELF program header table out of bounds")
	}
	if shnum == 0 && shoff != 0 {
		return errors.New("ELF extended section numbering rejected")
	}
	if shnum > 0 {
		if shoff == 0 || shentsize != expectedShentsize || !elfTableWithinBounds(shoff, uint64(shnum), uint64(shentsize), uint64(size)) {
			return errors.New("ELF section header table out of bounds")
		}
		if shstrndx == 0xffff {
			return errors.New("ELF extended section name numbering rejected")
		}
		if shstrndx != 0 && int(shstrndx) >= int(shnum) {
			return errors.New("ELF shstrndx out of bounds")
		}
	} else if shstrndx != 0 {
		return errors.New("ELF shstrndx without section table")
	}
	var sectionNames []uint32
	if shnum > 0 {
		sectionNames = make([]uint32, shnum)
	}
	var shstrOffset, shstrSize uint64
	var haveShstr bool
	var totalSectionBytes uint64
	var totalUncompressedBytes uint64
	if shnum > 0 {
		entrySize := uint64(shentsize)
		for i := 0; i < int(shnum); i++ {
			var raw [64]byte
			if _, err := r.ReadAt(raw[:entrySize], int64(shoff+uint64(i)*entrySize)); err != nil {
				return err
			}
			sectionNames[i] = bo.Uint32(raw[0:4])
			var shType uint32
			var shFlags, shOffset, shSize uint64
			if class == 2 {
				shType = bo.Uint32(raw[4:8])
				shFlags = bo.Uint64(raw[8:16])
				shOffset = bo.Uint64(raw[24:32])
				shSize = bo.Uint64(raw[32:40])
			} else {
				shType = bo.Uint32(raw[4:8])
				shFlags = uint64(bo.Uint32(raw[8:12]))
				shOffset = uint64(bo.Uint32(raw[16:20]))
				shSize = uint64(bo.Uint32(raw[20:24]))
			}
			compressed := shFlags&uint64(elf.SHF_COMPRESSED) != 0
			if compressed && shFlags&uint64(elf.SHF_ALLOC) != 0 {
				return fmt.Errorf("compressed ELF section %d is allocatable", i)
			}
			isShstr := shstrndx != 0 && i == int(shstrndx)
			if compressed && isShstr {
				return errors.New("compressed ELF shstrtab rejected")
			}
			if shType != uint32(elf.SHT_NOBITS) {
				if shOffset > uint64(size) || shSize > uint64(size)-shOffset {
					return fmt.Errorf("ELF section %d out of bounds", i)
				}
				if shSize > uint64(maxELFSectionDataBytes)-totalSectionBytes {
					return errors.New("ELF aggregate section bytes exceed cap")
				}
				totalSectionBytes += shSize
			}
			if compressed {
				if shType == uint32(elf.SHT_NOBITS) {
					return fmt.Errorf("compressed ELF section %d is NOBITS", i)
				}
				uncompressed, err := validateELFCompressedSection(r, bo, class, shOffset, shSize, i)
				if err != nil {
					return err
				}
				if uncompressed > maxELFUncompressedSectionSize {
					return fmt.Errorf("compressed ELF section %d exceeds uncompressed size cap", i)
				}
				if uncompressed > uint64(maxELFUncompressedTotalBytes)-totalUncompressedBytes {
					return errors.New("ELF aggregate uncompressed section bytes exceed cap")
				}
				totalUncompressedBytes += uncompressed
			}
			if isShstr {
				if shType != uint32(elf.SHT_STRTAB) {
					return errors.New("ELF shstrtab is not a string table")
				}
				if shSize > maxELFStrTabBytes {
					return errors.New("ELF shstrtab exceeds size cap")
				}
				shstrOffset, shstrSize, haveShstr = shOffset, shSize, true
			}
		}
	}
	if len(sectionNames) > 0 {
		if shstrndx == 0 {
			for i, nameIdx := range sectionNames {
				if nameIdx != 0 {
					return fmt.Errorf("ELF section %d name without shstrtab", i)
				}
			}
		} else {
			if !haveShstr {
				return errors.New("ELF shstrtab missing")
			}
			shstr, err := readELFDataAt(r, shstrOffset, shstrSize, uint64(size), maxELFStrTabBytes)
			if err != nil {
				return err
			}
			var totalNameBytes uint64
			for i, nameIdx := range sectionNames {
				if uint64(nameIdx) >= uint64(len(shstr)) {
					return fmt.Errorf("ELF section %d name out of bounds", i)
				}
				rest := shstr[nameIdx:]
				var length uint64
				if nul := bytes.IndexByte(rest, 0); nul >= 0 {
					length = uint64(nul)
				} else {
					length = uint64(len(rest))
				}
				totalNameBytes += length
				if totalNameBytes > maxELFSectionNameBytes {
					return errors.New("ELF aggregate section name bytes exceed cap")
				}
			}
		}
	}
	if phnum > 0 {
		entrySize := uint64(phentsize)
		for i := 0; i < int(phnum); i++ {
			var raw [64]byte
			if _, err := r.ReadAt(raw[:entrySize], int64(phoff+uint64(i)*entrySize)); err != nil {
				return err
			}
			var pOffset, pFilesz uint64
			if class == 2 {
				pOffset = bo.Uint64(raw[8:16])
				pFilesz = bo.Uint64(raw[32:40])
			} else {
				pOffset = uint64(bo.Uint32(raw[4:8]))
				pFilesz = uint64(bo.Uint32(raw[16:20]))
			}
			if pOffset > uint64(size) || pFilesz > uint64(size)-pOffset {
				return errors.New("ELF program header out of bounds")
			}
		}
	}
	return nil
}

func validateELFCompressedSection(r io.ReaderAt, bo binary.ByteOrder, class byte, offset, size uint64, index int) (uint64, error) {
	if size > maxELFCompressedSectionBytes {
		return 0, fmt.Errorf("compressed ELF section %d exceeds size cap", index)
	}
	headerLen := uint64(12)
	if class == 2 {
		headerLen = 24
	}
	if size < headerLen {
		return 0, fmt.Errorf("compressed ELF section %d header is truncated", index)
	}
	var chdr [24]byte
	if _, err := r.ReadAt(chdr[:headerLen], int64(offset)); err != nil {
		return 0, err
	}
	compression := bo.Uint32(chdr[0:4])
	if compression != uint32(elf.COMPRESS_ZLIB) && compression != uint32(elf.COMPRESS_ZSTD) {
		return 0, fmt.Errorf("compressed ELF section %d has unsupported compression", index)
	}
	if class == 2 {
		return bo.Uint64(chdr[8:16]), nil
	}
	return uint64(bo.Uint32(chdr[4:8])), nil
}

func readELFDataAt(r io.ReaderAt, offset, size, fileSize, maxBytes uint64) ([]byte, error) {
	if size > maxBytes {
		return nil, fmt.Errorf("ELF data exceeds %d byte cap", maxBytes)
	}
	if offset > fileSize || size > fileSize-offset {
		return nil, errors.New("ELF data out of bounds")
	}
	buf := make([]byte, int(size))
	if size == 0 {
		return buf, nil
	}
	if _, err := r.ReadAt(buf, int64(offset)); err != nil {
		return nil, err
	}
	return buf, nil
}

func elfTableWithinBounds(offset, count, entrySize, size uint64) bool {
	if count == 0 || entrySize == 0 || offset > size {
		return false
	}
	remaining := size - offset
	if count > remaining/entrySize {
		return false
	}
	return true
}
