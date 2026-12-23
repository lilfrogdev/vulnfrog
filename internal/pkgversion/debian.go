package pkgversion

import (
	"errors"
	"strings"
)

func compareDebianVersions(installed, target string) (int, error) {
	leftEpoch, leftUpstream, leftRevision, err := parseDebianVersion(installed)
	if err != nil {
		return 0, err
	}
	rightEpoch, rightUpstream, rightRevision, err := parseDebianVersion(target)
	if err != nil {
		return 0, err
	}
	if result := CompareNumeric(leftEpoch, rightEpoch); result != 0 {
		return result, nil
	}
	if result := CompareDebianPart(leftUpstream, rightUpstream); result != 0 {
		return result, nil
	}
	return CompareDebianPart(leftRevision, rightRevision), nil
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

func CompareDebianPart(left, right string) int {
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
