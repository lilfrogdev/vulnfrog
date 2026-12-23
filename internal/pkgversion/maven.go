package pkgversion

import (
	"errors"
	"fmt"
	"strings"
)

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
		return CompareNumeric(item.num, "0") == 0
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
			return CompareNumeric(left.num, right.num)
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
		if CompareNumeric(item.num, "0") == 0 {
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
