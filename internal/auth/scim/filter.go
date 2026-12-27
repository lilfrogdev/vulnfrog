package scim

import (
	"encoding/json"
	"errors"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const MaxFilterBytes = 256

var ErrInvalidFilter = errors.New("invalid filter")

type FilterError struct {
	Detail string
}

func (e *FilterError) Error() string {
	if e == nil || e.Detail == "" {
		return "invalid filter"
	}
	return e.Detail
}

func (e *FilterError) Unwrap() error {
	return ErrInvalidFilter
}

type filterAttrKind int

const (
	filterString filterAttrKind = iota
	filterBool
)

type filterAttr struct {
	name string
	kind filterAttrKind
}

var userFilterAttrs = map[string]filterAttr{
	"username":     {name: "userName", kind: filterString},
	"externalid":   {name: "externalId", kind: filterString},
	"emails.value": {name: "emails.value", kind: filterString},
	"active":       {name: "active", kind: filterBool},
}

var groupFilterAttrs = map[string]filterAttr{
	"displayname": {name: "displayName", kind: filterString},
	"externalid":  {name: "externalId", kind: filterString},
}

type parsedFilter struct {
	attribute string
	kind      filterAttrKind
	str       string
	b         bool
}

func ParseUserFilter(raw string) (store.SCIMUserFilter, error) {
	var out store.SCIMUserFilter
	if raw == "" {
		return out, nil
	}
	if strings.TrimSpace(raw) == "" {
		return out, &FilterError{Detail: "filter is empty"}
	}
	parsed, err := parseFilter(raw, userFilterAttrs)
	if err != nil {
		return out, err
	}
	switch parsed.attribute {
	case "userName":
		out.UserName = parsed.str
	case "externalId":
		out.ExternalID = parsed.str
	case "emails.value":
		out.Email = parsed.str
	case "active":
		value := parsed.b
		out.Active = &value
	}
	return out, nil
}

func ParseGroupFilter(raw string) (store.SCIMGroupFilter, error) {
	var out store.SCIMGroupFilter
	if raw == "" {
		return out, nil
	}
	if strings.TrimSpace(raw) == "" {
		return out, &FilterError{Detail: "filter is empty"}
	}
	parsed, err := parseFilter(raw, groupFilterAttrs)
	if err != nil {
		return out, err
	}
	switch parsed.attribute {
	case "displayName":
		out.DisplayName = parsed.str
	case "externalId":
		out.ExternalID = parsed.str
	}
	return out, nil
}

func parseFilter(raw string, allowed map[string]filterAttr) (parsedFilter, error) {
	if len(raw) > MaxFilterBytes {
		return parsedFilter{}, &FilterError{Detail: "filter exceeds maximum length"}
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return parsedFilter{}, &FilterError{Detail: "filter is empty"}
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\t' {
			return parsedFilter{}, &FilterError{Detail: "filter contains control characters"}
		}
	}
	i := 0
	attrStart := i
	for i < len(s) && !isFilterSpace(s[i]) {
		i++
	}
	attrRaw := s[attrStart:i]
	if attrRaw == "" {
		return parsedFilter{}, &FilterError{Detail: "filter attribute is required"}
	}
	if i >= len(s) {
		return parsedFilter{}, &FilterError{Detail: "filter operator is required"}
	}
	i = skipFilterSpace(s, i)
	opStart := i
	for i < len(s) && !isFilterSpace(s[i]) {
		i++
	}
	op := strings.ToLower(s[opStart:i])
	if op != "eq" {
		return parsedFilter{}, &FilterError{Detail: "unsupported filter operator"}
	}
	if i >= len(s) {
		return parsedFilter{}, &FilterError{Detail: "filter value is required"}
	}
	i = skipFilterSpace(s, i)
	if i >= len(s) {
		return parsedFilter{}, &FilterError{Detail: "filter value is required"}
	}
	attr, ok := allowed[strings.ToLower(attrRaw)]
	if !ok {
		return parsedFilter{}, &FilterError{Detail: "unsupported filter attribute"}
	}
	parsed := parsedFilter{attribute: attr.name, kind: attr.kind}
	if s[i] == '"' {
		if attr.kind != filterString {
			return parsedFilter{}, &FilterError{Detail: "filter value must be a boolean"}
		}
		value, next, err := readQuotedString(s, i)
		if err != nil {
			return parsedFilter{}, err
		}
		parsed.str = value
		i = next
	} else {
		if attr.kind != filterBool {
			return parsedFilter{}, &FilterError{Detail: "filter value must be a quoted string"}
		}
		valStart := i
		for i < len(s) && !isFilterSpace(s[i]) {
			i++
		}
		switch strings.ToLower(s[valStart:i]) {
		case "true":
			parsed.b = true
		case "false":
			parsed.b = false
		default:
			return parsedFilter{}, &FilterError{Detail: "filter value must be true or false"}
		}
	}
	i = skipFilterSpace(s, i)
	if i != len(s) {
		return parsedFilter{}, &FilterError{Detail: "unexpected trailing filter tokens"}
	}
	return parsed, nil
}

func readQuotedString(s string, start int) (string, int, error) {
	i := start + 1
	for i < len(s) {
		switch s[i] {
		case '\\':
			i += 2
		case '"':
			literal := s[start : i+1]
			var out string
			if err := json.Unmarshal([]byte(literal), &out); err != nil {
				return "", 0, &FilterError{Detail: "invalid quoted string literal"}
			}
			return out, i + 1, nil
		default:
			i++
		}
	}
	return "", 0, &FilterError{Detail: "unterminated quoted string literal"}
}

func isFilterSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func skipFilterSpace(s string, i int) int {
	for i < len(s) && isFilterSpace(s[i]) {
		i++
	}
	return i
}
