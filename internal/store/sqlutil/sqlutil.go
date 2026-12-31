package sqlutil

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
)

type Dialect uint8

const (
	DialectSQLite Dialect = iota
	DialectPostgres
)

// Rebind numbers positional parameters while leaving quoted SQL and comments intact.
func Rebind(dialect Dialect, query string) string {
	if dialect != DialectPostgres || !strings.Contains(query, "?") {
		return query
	}
	var out strings.Builder
	start, param := 0, 1
	for i := 0; i < len(query); {
		switch {
		case query[i] == '?':
			out.WriteString(query[start:i])
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(param))
			param++
			i++
			start = i
		case query[i] == '\'' || query[i] == '"':
			quote := query[i]
			escape := quote == '\'' && i > 0 && (query[i-1] == 'e' || query[i-1] == 'E') && (i == 1 || !identifierByte(query[i-2]))
			i++
			for i < len(query) {
				if escape && query[i] == '\\' && i+1 < len(query) {
					i += 2
					continue
				}
				i++
				if query[i-1] == quote {
					if i == len(query) || query[i] != quote {
						break
					}
					i++
				}
			}
		case strings.HasPrefix(query[i:], "--"):
			i += 2
			for i < len(query) && query[i] != '\n' && query[i] != '\r' {
				i++
			}
		case strings.HasPrefix(query[i:], "/*"):
			i += 2
			for depth := 1; depth > 0 && i < len(query); {
				switch {
				case strings.HasPrefix(query[i:], "/*"):
					depth++
					i += 2
				case strings.HasPrefix(query[i:], "*/"):
					depth--
					i += 2
				default:
					i++
				}
			}
		case query[i] == '$' && (i == 0 || !identifierByte(query[i-1])):
			end := i + 1
			for end < len(query) && identifierByte(query[end]) {
				end++
			}
			if end < len(query) && query[end] == '$' && (end == i+1 || query[i+1] < '0' || query[i+1] > '9') {
				tag := query[i : end+1]
				i = end + 1
				if offset := strings.Index(query[i:], tag); offset >= 0 {
					i += offset + len(tag)
				} else {
					i = len(query)
				}
			} else {
				i++
			}
		default:
			i++
		}
	}
	out.WriteString(query[start:])
	return out.String()
}

func identifierByte(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 128
}

func InPlaceholders(n int) string {
	return InPlaceholdersFrom(DialectSQLite, 1, n)
}

func InPlaceholdersFrom(dialect Dialect, start, n int) string {
	if n <= 0 {
		return ""
	}
	if dialect != DialectPostgres {
		return "?" + strings.Repeat(",?", n-1)
	}
	var out strings.Builder
	start = max(1, start)
	for i := range n {
		if i != 0 {
			out.WriteByte(',')
		}
		out.WriteByte('$')
		out.WriteString(strconv.Itoa(start + i))
	}
	return out.String()
}

func ChunkStrings(items []string, size int) [][]string {
	if size <= 0 {
		size = 500
	}
	return slices.Collect(slices.Chunk(items, size))
}

func NormalizeBatchIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, raw := range ids {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

func EncodeKeysetCursor(sortKey, id string) string {
	data, _ := json.Marshal([2]string{sortKey, id})
	return base64.RawURLEncoding.EncodeToString(data)
}

func DecodeKeysetCursor(cursor string) (sortKey, id string, err error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(cursor)
	var pair []*string
	if err != nil || json.Unmarshal(data, &pair) != nil || len(pair) != 2 || pair[0] == nil || pair[1] == nil || *pair[1] == "" {
		return "", "", errors.New("invalid keyset cursor")
	}
	return *pair[0], *pair[1], nil
}
