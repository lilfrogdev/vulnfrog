package pkgversion

import (
	"errors"
	"fmt"
	"strings"
)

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
	if result := CompareNumeric(left.epoch, right.epoch); result != 0 {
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
		if result := CompareNumeric(l, r); result != 0 {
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
		if result := CompareNumeric(left.preNum, right.preNum); result != 0 {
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
		if result := CompareNumeric(left.postNum, right.postNum); result != 0 {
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
		return CompareNumeric(left.devNum, right.devNum), nil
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
