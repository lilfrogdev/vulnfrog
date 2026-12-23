package pkgversion

import (
	"errors"
	"strings"
)

func compareAlpineVersions(installed, target string) (int, error) {
	leftEpoch, leftBase, leftRev, err := parseAlpineVersion(installed)
	if err != nil {
		return 0, err
	}
	rightEpoch, rightBase, rightRev, err := parseAlpineVersion(target)
	if err != nil {
		return 0, err
	}
	if result := CompareNumeric(leftEpoch, rightEpoch); result != 0 {
		return result, nil
	}
	if result := compareAlpineUpstream(leftBase, rightBase); result != 0 {
		return result, nil
	}
	return CompareNumeric(leftRev, rightRev), nil
}

func SplitAlpineRevision(version string) (base, revision string, ok bool) {
	index := strings.LastIndex(version, "-r")
	if index <= 0 || index+2 >= len(version) {
		return version, "", false
	}
	revision = version[index+2:]
	for i := 0; i < len(revision); i++ {
		if !isASCIIDigit(revision[i]) {
			return version, "", false
		}
	}
	return version[:index], revision, true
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
	if base, rev, ok := SplitAlpineRevision(rest); ok {
		revision = rev
		rest = base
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
			if result := CompareNumeric(l.value, r.value); result != 0 {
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
		if result := CompareNumeric(lNum, rNum); result != 0 {
			return result
		}
		if lName != rName {
			return strings.Compare(lName, rName)
		}
	}
	return 0
}
