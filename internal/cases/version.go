package cases

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
)

const maxVersionStringLength = 512

func normalizeEcosystem(ecosystem string) string {
	value := strings.ToLower(strings.TrimSpace(ecosystem))
	if idx := strings.IndexByte(value, ':'); idx >= 0 {
		value = value[:idx]
	}
	return value
}

func SupportedVersionEcosystem(ecosystem string) bool {
	switch normalizeEcosystem(ecosystem) {
	case "debian", "ubuntu", "alpine", "rhel", "centos", "rocky", "almalinux",
		"fedora", "amazon", "suse", "opensuse",
		"go", "npm", "pypi", "cargo", "maven", "semver":
		return true
	}
	return false
}

func validateVersionString(version string) error {
	if version == "" {
		return errors.New("version is empty")
	}
	if len(version) > maxVersionStringLength {
		return fmt.Errorf("version exceeds %d bytes", maxVersionStringLength)
	}
	for _, r := range version {
		if r > 0x7e || r < 0x21 || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("version contains invalid character %q", r)
		}
	}
	return nil
}

func CompareEcosystemVersion(ecosystem, installed, target string) (int, error) {
	if !SupportedVersionEcosystem(ecosystem) {
		return 0, fmt.Errorf("unsupported ecosystem %q", ecosystem)
	}
	if err := validateVersionString(installed); err != nil {
		return 0, fmt.Errorf("invalid installed version: %w", err)
	}
	if err := validateVersionString(target); err != nil {
		return 0, fmt.Errorf("invalid target version: %w", err)
	}
	base := normalizeEcosystem(ecosystem)
	switch base {
	case "debian", "ubuntu":
		return compareDebianVersions(installed, target)
	case "alpine":
		return compareAlpineVersions(installed, target)
	case "rhel", "centos", "rocky", "almalinux", "fedora", "amazon", "suse", "opensuse":
		return compareRPMVersions(installed, target)
	case "go", "npm", "cargo", "semver":
		return compareSemver(installed, target)
	case "pypi":
		return comparePEP440(installed, target)
	case "maven":
		return compareMavenVersions(installed, target)
	}
	return 0, fmt.Errorf("unsupported ecosystem %q", ecosystem)
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIDigit(c) || isASCIIAlpha(c)
}

func compareNumericString(left, right string) int {
	left = strings.TrimLeft(left, "0")
	right = strings.TrimLeft(right, "0")
	if left == "" {
		left = "0"
	}
	if right == "" {
		right = "0"
	}
	if len(left) != len(right) {
		if len(left) > len(right) {
			return 1
		}
		return -1
	}
	return strings.Compare(left, right)
}

func parseNumericEpoch(raw, context string) (string, error) {
	if raw == "" {
		return "0", nil
	}
	for i := 0; i < len(raw); i++ {
		if !isASCIIDigit(raw[i]) {
			return "", fmt.Errorf("invalid %s epoch %q", context, raw)
		}
	}
	return raw, nil
}

// Debian / Ubuntu

func compareDebianVersions(installed, target string) (int, error) {
	leftEpoch, leftUpstream, leftRevision, err := parseDebianVersion(installed)
	if err != nil {
		return 0, err
	}
	rightEpoch, rightUpstream, rightRevision, err := parseDebianVersion(target)
	if err != nil {
		return 0, err
	}
	if result := compareNumericString(leftEpoch, rightEpoch); result != 0 {
		return result, nil
	}
	if result := compareDebianPart(leftUpstream, rightUpstream); result != 0 {
		return result, nil
	}
	return compareDebianPart(leftRevision, rightRevision), nil
}

func parseDebianVersion(version string) (epoch, upstream, revision string, err error) {
	rest := version
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		epoch, err = parseNumericEpoch(rest[:idx], "debian")
		if err != nil {
			return "", "", "", err
		}
		rest = rest[idx+1:]
	} else {
		epoch = "0"
	}
	if rest == "" {
		return "", "", "", errors.New("debian version upstream is empty")
	}
	if idx := strings.LastIndexByte(rest, '-'); idx >= 0 {
		upstream = rest[:idx]
		revision = rest[idx+1:]
		if revision == "" {
			return "", "", "", errors.New("debian version revision is empty")
		}
	} else {
		upstream = rest
		revision = "0"
	}
	if upstream == "" {
		return "", "", "", errors.New("debian version upstream is empty")
	}
	return epoch, upstream, revision, nil
}

func compareDebianPart(left, right string) int {
	i, j := 0, 0
	for i < len(left) || j < len(right) {
		for (i < len(left) && !isASCIIDigit(left[i])) || (j < len(right) && !isASCIIDigit(right[j])) {
			leftOrder := debianCharOrder(byteAt(left, i))
			rightOrder := debianCharOrder(byteAt(right, j))
			if leftOrder != rightOrder {
				if leftOrder < rightOrder {
					return -1
				}
				return 1
			}
			if i < len(left) {
				i++
			}
			if j < len(right) {
				j++
			}
		}
		for i < len(left) && left[i] == '0' {
			i++
		}
		for j < len(right) && right[j] == '0' {
			j++
		}
		leftStart, rightStart := i, j
		for i < len(left) && isASCIIDigit(left[i]) {
			i++
		}
		for j < len(right) && isASCIIDigit(right[j]) {
			j++
		}
		if leftLen, rightLen := i-leftStart, j-rightStart; leftLen != rightLen {
			if leftLen > rightLen {
				return 1
			}
			return -1
		}
		if result := strings.Compare(left[leftStart:i], right[rightStart:j]); result != 0 {
			return result
		}
	}
	return 0
}

func debianCharOrder(char byte) int {
	switch {
	case char == 0:
		return 0
	case isASCIIDigit(char):
		return 0
	case char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z':
		return int(char)
	case char == '~':
		return -1
	default:
		return int(char) + 256
	}
}

func byteAt(value string, index int) byte {
	if index < 0 || index >= len(value) {
		return 0
	}
	return value[index]
}

// Alpine

func compareAlpineVersions(installed, target string) (int, error) {
	leftEpoch, leftBase, leftRev, err := parseAlpineVersion(installed)
	if err != nil {
		return 0, err
	}
	rightEpoch, rightBase, rightRev, err := parseAlpineVersion(target)
	if err != nil {
		return 0, err
	}
	if result := compareNumericString(leftEpoch, rightEpoch); result != 0 {
		return result, nil
	}
	if result := compareAlpineUpstream(leftBase, rightBase); result != 0 {
		return result, nil
	}
	return compareNumericString(leftRev, rightRev), nil
}

func parseAlpineVersion(version string) (epoch, upstream, revision string, err error) {
	rest := version
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		epoch, err = parseNumericEpoch(rest[:idx], "alpine")
		if err != nil {
			return "", "", "", err
		}
		rest = rest[idx+1:]
	} else {
		epoch = "0"
	}
	revision = "0"
	if idx := strings.LastIndex(rest, "-r"); idx > 0 && idx+2 < len(rest) {
		rev := rest[idx+2:]
		valid := true
		for i := 0; i < len(rev); i++ {
			if !isASCIIDigit(rev[i]) {
				valid = false
				break
			}
		}
		if valid {
			revision = rev
			rest = rest[:idx]
		}
	}
	if rest == "" {
		return "", "", "", errors.New("alpine version is empty")
	}
	return epoch, rest, revision, nil
}

type alpineToken struct {
	isNum bool
	value string
}

func tokenizeAlpineBase(value string) []alpineToken {
	tokens := make([]alpineToken, 0)
	for i := 0; i < len(value); {
		c := value[i]
		if isASCIIDigit(c) {
			start := i
			for i < len(value) && isASCIIDigit(value[i]) {
				i++
			}
			tokens = append(tokens, alpineToken{isNum: true, value: value[start:i]})
			continue
		}
		if isASCIIAlpha(c) {
			start := i
			for i < len(value) && isASCIIAlpha(value[i]) {
				i++
			}
			tokens = append(tokens, alpineToken{isNum: false, value: strings.ToLower(value[start:i])})
			continue
		}
		i++
	}
	return tokens
}

func compareAlpineUpstream(left, right string) int {
	leftBase, leftSuffix := left, ""
	if idx := strings.IndexByte(left, '_'); idx >= 0 {
		leftBase, leftSuffix = left[:idx], left[idx+1:]
	}
	rightBase, rightSuffix := right, ""
	if idx := strings.IndexByte(right, '_'); idx >= 0 {
		rightBase, rightSuffix = right[:idx], right[idx+1:]
	}
	if result := compareAlpineTokens(tokenizeAlpineBase(leftBase), tokenizeAlpineBase(rightBase)); result != 0 {
		return result
	}
	return compareAlpineSuffixes(leftSuffix, rightSuffix)
}

func compareAlpineTokens(left, right []alpineToken) int {
	for i := 0; i < len(left) || i < len(right); i++ {
		if i >= len(left) {
			return -1
		}
		if i >= len(right) {
			return 1
		}
		l, r := left[i], right[i]
		if l.isNum && r.isNum {
			if result := compareNumericString(l.value, r.value); result != 0 {
				return result
			}
			continue
		}
		if !l.isNum && !r.isNum {
			if result := strings.Compare(l.value, r.value); result != 0 {
				return result
			}
			continue
		}
		if l.isNum {
			return 1
		}
		return -1
	}
	return 0
}

type alpineSuffix struct {
	name   string
	rank   int
	number string
}

func alpineSuffixRank(name string) int {
	switch name {
	case "alpha", "a":
		return -4
	case "beta", "b":
		return -3
	case "pre":
		return -2
	case "rc", "c":
		return -1
	case "cvs":
		return 1
	case "svn":
		return 2
	case "git":
		return 3
	case "hg":
		return 4
	case "p":
		return 5
	}
	return 0
}

func parseAlpineSuffixes(value string) []alpineSuffix {
	if value == "" {
		return nil
	}
	parts := strings.Split(value, "_")
	out := make([]alpineSuffix, 0, len(parts))
	for _, part := range parts {
		if part == "" {
			continue
		}
		i := 0
		for i < len(part) && isASCIIAlpha(part[i]) {
			i++
		}
		name := strings.ToLower(part[:i])
		num := part[i:]
		if num != "" {
			valid := true
			for j := 0; j < len(num); j++ {
				if !isASCIIDigit(num[j]) {
					valid = false
					break
				}
			}
			if !valid {
				name = strings.ToLower(part)
				num = ""
			}
		}
		if name == "" {
			name = strings.ToLower(part)
		}
		out = append(out, alpineSuffix{name: name, rank: alpineSuffixRank(name), number: num})
	}
	return out
}

func compareAlpineSuffixes(leftRaw, rightRaw string) int {
	left := parseAlpineSuffixes(leftRaw)
	right := parseAlpineSuffixes(rightRaw)
	for i := 0; i < len(left) || i < len(right); i++ {
		lRank, lNum, lName := 0, "0", ""
		rRank, rNum, rName := 0, "0", ""
		if i < len(left) {
			lRank, lNum, lName = left[i].rank, left[i].number, left[i].name
		}
		if i < len(right) {
			rRank, rNum, rName = right[i].rank, right[i].number, right[i].name
		}
		if lRank != rRank {
			if lRank < rRank {
				return -1
			}
			return 1
		}
		if result := compareNumericString(lNum, rNum); result != 0 {
			return result
		}
		if lName != rName {
			return strings.Compare(lName, rName)
		}
	}
	return 0
}

// RPM / RHEL / Fedora / Amazon / SUSE

func compareRPMVersions(installed, target string) (int, error) {
	leftEpoch, leftVersion, leftRelease, err := parseRPMVersion(installed)
	if err != nil {
		return 0, err
	}
	rightEpoch, rightVersion, rightRelease, err := parseRPMVersion(target)
	if err != nil {
		return 0, err
	}
	if result := compareNumericString(leftEpoch, rightEpoch); result != 0 {
		return result, nil
	}
	if result := rpmvercmp(leftVersion, rightVersion); result != 0 {
		return result, nil
	}
	return rpmvercmp(leftRelease, rightRelease), nil
}

func parseRPMVersion(version string) (epoch, ver, release string, err error) {
	rest := version
	if idx := strings.IndexByte(rest, ':'); idx >= 0 {
		epoch, err = parseNumericEpoch(rest[:idx], "rpm")
		if err != nil {
			return "", "", "", err
		}
		rest = rest[idx+1:]
	} else {
		epoch = "0"
	}
	if idx := strings.LastIndexByte(rest, '-'); idx >= 0 {
		ver = rest[:idx]
		release = rest[idx+1:]
		if release == "" {
			return "", "", "", errors.New("rpm release is empty")
		}
	} else {
		ver = rest
	}
	if ver == "" {
		return "", "", "", errors.New("rpm version is empty")
	}
	return epoch, ver, release, nil
}

func rpmvercmp(left, right string) int {
	i, j := 0, 0
	for i < len(left) || j < len(right) {
		for i < len(left) && !isASCIIAlnum(left[i]) && left[i] != '~' && left[i] != '^' {
			i++
		}
		for j < len(right) && !isASCIIAlnum(right[j]) && right[j] != '~' && right[j] != '^' {
			j++
		}
		if (i < len(left) && left[i] == '~') || (j < len(right) && right[j] == '~') {
			if !(i < len(left) && left[i] == '~') {
				return 1
			}
			if !(j < len(right) && right[j] == '~') {
				return -1
			}
			i++
			j++
			continue
		}
		if i >= len(left) || j >= len(right) {
			if i >= len(left) && j >= len(right) {
				return 0
			}
			if i >= len(left) {
				if j < len(right) && right[j] == '^' {
					return -1
				}
				return -1
			}
			if i < len(left) && left[i] == '^' {
				return 1
			}
			return 1
		}
		if left[i] == '^' || right[j] == '^' {
			if left[i] == '^' && right[j] == '^' {
				i++
				j++
				continue
			}
			if left[i] == '^' {
				return -1
			}
			return 1
		}
		leftDigit := isASCIIDigit(left[i])
		rightDigit := isASCIIDigit(right[j])
		if leftDigit && rightDigit {
			leftStart := i
			for i < len(left) && isASCIIDigit(left[i]) {
				i++
			}
			rightStart := j
			for j < len(right) && isASCIIDigit(right[j]) {
				j++
			}
			if result := compareNumericString(left[leftStart:i], right[rightStart:j]); result != 0 {
				return result
			}
			continue
		}
		if !leftDigit && !rightDigit {
			leftStart := i
			for i < len(left) && isASCIIAlpha(left[i]) {
				i++
			}
			rightStart := j
			for j < len(right) && isASCIIAlpha(right[j]) {
				j++
			}
			if result := strings.Compare(left[leftStart:i], right[rightStart:j]); result != 0 {
				return result
			}
			continue
		}
		if leftDigit {
			return 1
		}
		return -1
	}
	return 0
}

// SemVer (Go, npm, Cargo)

type semverValue struct {
	core       []string
	prerelease []string
}

func parseSemver(value string) (semverValue, error) {
	rest := value
	if len(rest) > 1 && (rest[0] == 'v' || rest[0] == 'V') && isASCIIDigit(rest[1]) {
		rest = rest[1:]
	}
	if plus := strings.IndexByte(rest, '+'); plus >= 0 {
		build := rest[plus+1:]
		if build == "" {
			return semverValue{}, errors.New("semver build metadata is empty")
		}
		rest = rest[:plus]
	}
	pre := ""
	if dash := strings.IndexByte(rest, '-'); dash >= 0 {
		pre = rest[dash+1:]
		rest = rest[:dash]
		if pre == "" {
			return semverValue{}, errors.New("semver prerelease is empty")
		}
	}
	parts := strings.Split(rest, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return semverValue{}, fmt.Errorf("invalid semver core %q", rest)
	}
	core := make([]string, 3)
	for i := 0; i < 3; i++ {
		if i >= len(parts) {
			core[i] = "0"
			continue
		}
		if parts[i] == "" {
			return semverValue{}, fmt.Errorf("invalid semver core %q", rest)
		}
		for j := 0; j < len(parts[i]); j++ {
			if !isASCIIDigit(parts[i][j]) {
				return semverValue{}, fmt.Errorf("invalid semver core %q", rest)
			}
		}
		core[i] = parts[i]
	}
	var prerelease []string
	if pre != "" {
		ids := strings.Split(pre, ".")
		for _, id := range ids {
			if id == "" {
				return semverValue{}, errors.New("semver prerelease identifier is empty")
			}
			for k := 0; k < len(id); k++ {
				c := id[k]
				if !isASCIIAlnum(c) && c != '-' {
					return semverValue{}, fmt.Errorf("invalid semver prerelease identifier %q", id)
				}
			}
		}
		prerelease = ids
	}
	return semverValue{core: core, prerelease: prerelease}, nil
}

func compareSemver(installed, target string) (int, error) {
	left, err := parseSemver(installed)
	if err != nil {
		return 0, err
	}
	right, err := parseSemver(target)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 3; i++ {
		if result := compareNumericString(left.core[i], right.core[i]); result != 0 {
			return result, nil
		}
	}
	return compareSemverPrerelease(left.prerelease, right.prerelease), nil
}

func compareSemverPrerelease(left, right []string) int {
	if len(left) == 0 && len(right) == 0 {
		return 0
	}
	if len(left) == 0 {
		return 1
	}
	if len(right) == 0 {
		return -1
	}
	for i := 0; i < len(left) && i < len(right); i++ {
		if left[i] == right[i] {
			continue
		}
		leftNum := isNumericIdentifier(left[i])
		rightNum := isNumericIdentifier(right[i])
		switch {
		case leftNum && rightNum:
			if result := compareNumericString(left[i], right[i]); result != 0 {
				return result
			}
		case leftNum:
			return -1
		case rightNum:
			return 1
		default:
			return strings.Compare(left[i], right[i])
		}
	}
	switch {
	case len(left) < len(right):
		return -1
	case len(left) > len(right):
		return 1
	}
	return 0
}

func isNumericIdentifier(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		if !isASCIIDigit(value[i]) {
			return false
		}
	}
	return true
}

// PyPI (PEP 440 subset covering common version forms)

type pep440Version struct {
	epoch    string
	release  []string
	hasPre   bool
	preLabel int
	preNum   string
	hasPost  bool
	postNum  string
	hasDev   bool
	devNum   string
}

func parsePEP440(value string) (pep440Version, error) {
	var out pep440Version
	rest := strings.ToLower(value)
	if len(rest) > 1 && rest[0] == 'v' && isASCIIDigit(rest[1]) {
		rest = rest[1:]
	}
	if plus := strings.IndexByte(rest, '+'); plus >= 0 {
		return out, errors.New("unsupported PEP 440 local version")
	}
	if bang := strings.IndexByte(rest, '!'); bang >= 0 {
		epoch, err := parseNumericEpoch(rest[:bang], "pypi")
		if err != nil {
			return out, err
		}
		out.epoch = epoch
		rest = rest[bang+1:]
	} else {
		out.epoch = "0"
	}
	if rest == "" {
		return out, errors.New("pypi version is empty")
	}
	pos := 0
	releaseParts := make([]string, 0, 4)
	for pos < len(rest) {
		start := pos
		for pos < len(rest) && isASCIIDigit(rest[pos]) {
			pos++
		}
		if pos == start {
			break
		}
		releaseParts = append(releaseParts, rest[start:pos])
		if pos < len(rest) && rest[pos] == '.' && pos+1 < len(rest) && isASCIIDigit(rest[pos+1]) {
			pos++
			continue
		}
		break
	}
	if len(releaseParts) == 0 {
		return out, fmt.Errorf("invalid pypi release %q", rest)
	}
	rest = rest[pos:]
	out.release = releaseParts
	for rest != "" {
		for len(rest) > 0 && (rest[0] == '.' || rest[0] == '-' || rest[0] == '_') {
			rest = rest[1:]
		}
		if rest == "" {
			break
		}
		switch {
		case strings.HasPrefix(rest, "post") || strings.HasPrefix(rest, "rev"):
			prefixLen := 4
			if strings.HasPrefix(rest, "rev") {
				prefixLen = 3
			}
			rest = rest[prefixLen:]
			rest = skipPEP440SeparatorBeforeDigit(rest)
			num, remaining, err := readLeadingDigits(rest, true)
			if err != nil {
				return out, fmt.Errorf("invalid pypi post release: %w", err)
			}
			if out.hasPost {
				return out, errors.New("duplicate pypi post release")
			}
			out.hasPost = true
			out.postNum = num
			rest = remaining
		case strings.HasPrefix(rest, "dev"):
			rest = rest[3:]
			rest = skipPEP440SeparatorBeforeDigit(rest)
			num, remaining, err := readLeadingDigits(rest, true)
			if err != nil {
				return out, fmt.Errorf("invalid pypi dev release: %w", err)
			}
			if out.hasDev {
				return out, errors.New("duplicate pypi dev release")
			}
			out.hasDev = true
			out.devNum = num
			rest = remaining
		case strings.HasPrefix(rest, "alpha"), strings.HasPrefix(rest, "beta"),
			strings.HasPrefix(rest, "preview"), strings.HasPrefix(rest, "pre"),
			strings.HasPrefix(rest, "rc"), strings.HasPrefix(rest, "a"),
			strings.HasPrefix(rest, "b"), strings.HasPrefix(rest, "c"):
			label := 0
			prefixLen := 0
			switch {
			case strings.HasPrefix(rest, "alpha"):
				label, prefixLen = 0, 5
			case strings.HasPrefix(rest, "beta"):
				label, prefixLen = 1, 4
			case strings.HasPrefix(rest, "preview"):
				label, prefixLen = 2, 7
			case strings.HasPrefix(rest, "pre"):
				label, prefixLen = 2, 3
			case strings.HasPrefix(rest, "rc"):
				label, prefixLen = 2, 2
			case strings.HasPrefix(rest, "a"):
				label, prefixLen = 0, 1
			case strings.HasPrefix(rest, "b"):
				label, prefixLen = 1, 1
			case strings.HasPrefix(rest, "c"):
				label, prefixLen = 2, 1
			}
			rest = rest[prefixLen:]
			rest = skipPEP440SeparatorBeforeDigit(rest)
			num, remaining, err := readLeadingDigits(rest, false)
			if err != nil {
				return out, fmt.Errorf("invalid pypi prerelease: %w", err)
			}
			if out.hasPre {
				return out, errors.New("duplicate pypi prerelease")
			}
			out.hasPre = true
			out.preLabel = label
			out.preNum = num
			rest = remaining
		case isASCIIDigit(rest[0]):
			num, remaining, err := readLeadingDigits(rest, true)
			if err != nil {
				return out, fmt.Errorf("invalid pypi implicit post release: %w", err)
			}
			if out.hasPost {
				return out, errors.New("duplicate pypi post release")
			}
			out.hasPost = true
			out.postNum = num
			rest = remaining
		default:
			return out, fmt.Errorf("unrecognized pypi version suffix %q", rest)
		}
	}
	return out, nil
}

func skipPEP440SeparatorBeforeDigit(rest string) string {
	if len(rest) > 1 && (rest[0] == '.' || rest[0] == '-' || rest[0] == '_') && isASCIIDigit(rest[1]) {
		return rest[1:]
	}
	return rest
}

func readLeadingDigits(value string, required bool) (string, string, error) {
	i := 0
	for i < len(value) && isASCIIDigit(value[i]) {
		i++
	}
	if i == 0 {
		if required {
			return "", value, errors.New("expected numeric component")
		}
		return "0", value, nil
	}
	return value[:i], value[i:], nil
}

func comparePEP440(installed, target string) (int, error) {
	left, err := parsePEP440(installed)
	if err != nil {
		return 0, err
	}
	right, err := parsePEP440(target)
	if err != nil {
		return 0, err
	}
	if result := compareNumericString(left.epoch, right.epoch); result != 0 {
		return result, nil
	}
	maxRelease := len(left.release)
	if len(right.release) > maxRelease {
		maxRelease = len(right.release)
	}
	for i := 0; i < maxRelease; i++ {
		l, r := "0", "0"
		if i < len(left.release) {
			l = left.release[i]
		}
		if i < len(right.release) {
			r = right.release[i]
		}
		if result := compareNumericString(l, r); result != 0 {
			return result, nil
		}
	}
	preDiff := pep440PreRank(left) - pep440PreRank(right)
	if preDiff < 0 {
		return -1, nil
	}
	if preDiff > 0 {
		return 1, nil
	}
	if pep440PreRank(left) == 0 {
		if left.preLabel != right.preLabel {
			if left.preLabel < right.preLabel {
				return -1, nil
			}
			return 1, nil
		}
		if result := compareNumericString(left.preNum, right.preNum); result != 0 {
			return result, nil
		}
	}
	if left.hasPost != right.hasPost {
		if !left.hasPost {
			return -1, nil
		}
		return 1, nil
	}
	if left.hasPost {
		if result := compareNumericString(left.postNum, right.postNum); result != 0 {
			return result, nil
		}
	}
	if left.hasDev != right.hasDev {
		if left.hasDev {
			return -1, nil
		}
		return 1, nil
	}
	if left.hasDev {
		return compareNumericString(left.devNum, right.devNum), nil
	}
	return 0, nil
}

func pep440PreRank(v pep440Version) int {
	if !v.hasPre && !v.hasPost && v.hasDev {
		return -2
	}
	if v.hasPre {
		return 0
	}
	return 1
}

// Maven

type mavenItemKind int

const (
	mavenIntItem mavenItemKind = iota
	mavenStringItem
	mavenListItem
)

type mavenItem struct {
	kind mavenItemKind
	num  string
	qual string
	rank int
	list []*mavenItem
}

func newMavenInt(raw string) *mavenItem {
	return &mavenItem{kind: mavenIntItem, num: raw}
}

func newMavenString(raw string, followedByDigit bool) *mavenItem {
	qual := canonicalMavenQualifier(raw, followedByDigit)
	return &mavenItem{kind: mavenStringItem, qual: qual, rank: mavenQualifierRank(qual)}
}

func canonicalMavenQualifier(raw string, followedByDigit bool) string {
	if followedByDigit && len(raw) == 1 {
		switch raw {
		case "a":
			return "alpha"
		case "b":
			return "beta"
		case "m":
			return "milestone"
		}
	}
	switch raw {
	case "a":
		return "alpha"
	case "b":
		return "beta"
	case "m":
		return "milestone"
	case "cr":
		return "rc"
	case "ga", "final", "release":
		return ""
	}
	return raw
}

func mavenQualifierRank(qual string) int {
	switch qual {
	case "alpha":
		return 0
	case "beta":
		return 1
	case "milestone":
		return 2
	case "rc":
		return 3
	case "snapshot":
		return 4
	case "":
		return 5
	case "sp":
		return 6
	}
	return 7
}

func parseMavenVersion(value string) (*mavenItem, error) {
	lower := strings.ToLower(value)
	root := &mavenItem{kind: mavenListItem}
	current := root
	stack := []*mavenItem{root}
	isDigit := false
	startIndex := 0
	hasAlnum := false
	addToken := func(end int) {
		raw := lower[startIndex:end]
		if isDigit {
			current.list = append(current.list, newMavenInt(raw))
			return
		}
		current.list = append(current.list, newMavenString(raw, false))
	}
	openSublist := func() {
		child := &mavenItem{kind: mavenListItem}
		current.list = append(current.list, child)
		stack = append(stack, child)
		current = child
	}
	for i := 0; i < len(lower); i++ {
		c := lower[i]
		switch {
		case c == '.' || c == '_':
			if i == startIndex {
				current.list = append(current.list, newMavenInt("0"))
			} else {
				addToken(i)
			}
			startIndex = i + 1
			if i+1 < len(lower) && isASCIIAlpha(lower[i+1]) {
				openSublist()
			}
		case c == '-':
			if i == startIndex {
				current.list = append(current.list, newMavenInt("0"))
			} else {
				addToken(i)
			}
			startIndex = i + 1
			openSublist()
		case isASCIIDigit(c):
			hasAlnum = true
			if !isDigit && i > startIndex {
				current.list = append(current.list, newMavenString(lower[startIndex:i], true))
				startIndex = i
				openSublist()
			}
			isDigit = true
		case isASCIIAlpha(c):
			hasAlnum = true
			if isDigit && i > startIndex {
				current.list = append(current.list, newMavenInt(lower[startIndex:i]))
				startIndex = i
				openSublist()
			}
			isDigit = false
		default:
			return nil, fmt.Errorf("invalid maven version character %q", c)
		}
	}
	if len(lower) > startIndex {
		addToken(len(lower))
	}
	if !hasAlnum {
		return nil, errors.New("maven version has no components")
	}
	for i := len(stack) - 1; i >= 0; i-- {
		normalizeMavenList(stack[i])
	}
	return root, nil
}

func normalizeMavenList(node *mavenItem) {
	for i := len(node.list) - 1; i >= 0; i-- {
		item := node.list[i]
		if mavenItemIsNull(item) {
			node.list = append(node.list[:i], node.list[i+1:]...)
			continue
		}
		if item.kind != mavenListItem {
			break
		}
	}
}

func mavenItemIsNull(item *mavenItem) bool {
	switch item.kind {
	case mavenIntItem:
		return compareNumericString(item.num, "0") == 0
	case mavenStringItem:
		return item.rank == 5
	case mavenListItem:
		return len(item.list) == 0
	}
	return false
}

func compareMavenItems(left, right *mavenItem) int {
	if left == nil {
		if right == nil {
			return 0
		}
		return -compareMavenItemToNull(right)
	}
	if right == nil {
		return compareMavenItemToNull(left)
	}
	switch left.kind {
	case mavenIntItem:
		if right.kind == mavenIntItem {
			return compareNumericString(left.num, right.num)
		}
		return 1
	case mavenStringItem:
		switch right.kind {
		case mavenIntItem:
			return -1
		case mavenStringItem:
			return compareMavenStringItems(left, right)
		default:
			return -1
		}
	case mavenListItem:
		switch right.kind {
		case mavenIntItem:
			return -1
		case mavenStringItem:
			return 1
		default:
			maxLen := len(left.list)
			if len(right.list) > maxLen {
				maxLen = len(right.list)
			}
			for i := 0; i < maxLen; i++ {
				var l, r *mavenItem
				if i < len(left.list) {
					l = left.list[i]
				}
				if i < len(right.list) {
					r = right.list[i]
				}
				if cmp := compareMavenItems(l, r); cmp != 0 {
					return cmp
				}
			}
			return 0
		}
	}
	return 0
}

func compareMavenStringItems(left, right *mavenItem) int {
	if left.rank != right.rank {
		if left.rank < right.rank {
			return -1
		}
		return 1
	}
	if left.rank == 7 {
		return strings.Compare(left.qual, right.qual)
	}
	return 0
}

func compareMavenItemToNull(item *mavenItem) int {
	switch item.kind {
	case mavenIntItem:
		if compareNumericString(item.num, "0") == 0 {
			return 0
		}
		return 1
	case mavenStringItem:
		switch {
		case item.rank < 5:
			return -1
		case item.rank > 5:
			return 1
		}
		return 0
	default:
		for _, child := range item.list {
			if cmp := compareMavenItemToNull(child); cmp != 0 {
				return cmp
			}
		}
		return 0
	}
}

func compareMavenVersions(installed, target string) (int, error) {
	left, err := parseMavenVersion(installed)
	if err != nil {
		return 0, err
	}
	right, err := parseMavenVersion(target)
	if err != nil {
		return 0, err
	}
	return compareMavenItems(left, right), nil
}
