package pkgversion

import (
	"errors"
	"strings"
)

func compareRPMVersions(installed, target string) (int, error) {
	leftEpoch, leftVersion, leftRelease, err := parseRPMVersion(installed)
	if err != nil {
		return 0, err
	}
	rightEpoch, rightVersion, rightRelease, err := parseRPMVersion(target)
	if err != nil {
		return 0, err
	}
	if result := CompareNumeric(leftEpoch, rightEpoch); result != 0 {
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
			if result := CompareNumeric(left[leftStart:i], right[rightStart:j]); result != 0 {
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
