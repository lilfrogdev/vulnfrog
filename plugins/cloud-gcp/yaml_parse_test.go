package main

import (
	"fmt"
	"strconv"
	"strings"
)

type yamlTestLine struct {
	indent int
	text   string
}

// Minimal block-style YAML reader for test parity checks of plugin.yaml (stdlib only).
func parseTestYAML(data []byte) (map[string]any, error) {
	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	var lines []yamlTestLine
	for _, raw := range rawLines {
		trimmedRight := strings.TrimRight(raw, " \t")
		if strings.TrimSpace(trimmedRight) == "" {
			continue
		}
		indent := 0
		for indent < len(trimmedRight) && trimmedRight[indent] == ' ' {
			indent++
		}
		if indent < len(trimmedRight) && trimmedRight[indent] == '\t' {
			return nil, fmt.Errorf("tabs not supported in test YAML")
		}
		lines = append(lines, yamlTestLine{indent: indent, text: trimmedRight[indent:]})
	}
	idx := 0
	val, err := parseYAMLBlock(lines, &idx, 0)
	if err != nil {
		return nil, err
	}
	m, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected top-level mapping, got %T", val)
	}
	return m, nil
}

func parseYAMLBlock(lines []yamlTestLine, idx *int, indent int) (any, error) {
	if *idx >= len(lines) {
		return nil, fmt.Errorf("unexpected end of YAML")
	}
	if lines[*idx].indent != indent {
		return nil, fmt.Errorf("indent mismatch at line %d: got %d want %d", *idx, lines[*idx].indent, indent)
	}
	if lines[*idx].text == "-" || strings.HasPrefix(lines[*idx].text, "- ") {
		return parseYAMLSequence(lines, idx, indent)
	}
	return parseYAMLMapping(lines, idx, indent)
}

func parseYAMLSequence(lines []yamlTestLine, idx *int, indent int) (any, error) {
	out := []any{}
	for *idx < len(lines) {
		ln := lines[*idx]
		if ln.indent < indent {
			break
		}
		if ln.indent != indent || (ln.text != "-" && !strings.HasPrefix(ln.text, "- ")) {
			break
		}
		rest := strings.TrimSpace(strings.TrimPrefix(ln.text, "-"))
		*idx++
		if rest == "" {
			if *idx < len(lines) && lines[*idx].indent > indent {
				v, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			} else {
				out = append(out, nil)
			}
			continue
		}
		if isYAMLKeyLine(rest) {
			sub := []yamlTestLine{{indent: indent + 2, text: rest}}
			for *idx < len(lines) && lines[*idx].indent > indent {
				sub = append(sub, lines[*idx])
				*idx++
			}
			subIdx := 0
			v, err := parseYAMLMapping(sub, &subIdx, indent+2)
			if err != nil {
				return nil, err
			}
			if subIdx != len(sub) {
				return nil, fmt.Errorf("unparsed lines in sequence item mapping")
			}
			out = append(out, v)
			continue
		}
		out = append(out, parseYAMLScalar(rest))
	}
	return out, nil
}

func parseYAMLMapping(lines []yamlTestLine, idx *int, indent int) (any, error) {
	out := map[string]any{}
	for *idx < len(lines) {
		ln := lines[*idx]
		if ln.indent < indent {
			break
		}
		if ln.indent != indent {
			return nil, fmt.Errorf("unexpected indent %d at %q (want %d)", ln.indent, ln.text, indent)
		}
		if ln.text == "-" || strings.HasPrefix(ln.text, "- ") {
			break
		}
		colon := strings.Index(ln.text, ":")
		if colon < 0 {
			return nil, fmt.Errorf("expected key: value in %q", ln.text)
		}
		key := strings.TrimSpace(ln.text[:colon])
		rest := strings.TrimSpace(ln.text[colon+1:])
		*idx++
		if rest != "" {
			out[key] = parseYAMLScalar(rest)
			continue
		}
		if *idx < len(lines) && lines[*idx].indent > indent {
			v, err := parseYAMLBlock(lines, idx, lines[*idx].indent)
			if err != nil {
				return nil, err
			}
			out[key] = v
		} else {
			out[key] = nil
		}
	}
	return out, nil
}

func isYAMLKeyLine(s string) bool {
	idx := strings.Index(s, ":")
	if idx <= 0 {
		return false
	}
	return idx == len(s)-1 || s[idx+1] == ' '
}

func parseYAMLScalar(s string) any {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		if unq, err := strconv.Unquote(s); err == nil {
			return unq
		}
		return s[1 : len(s)-1]
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	switch s {
	case "true":
		return true
	case "false":
		return false
	case "null", "~":
		return nil
	}
	if n, err := strconv.Atoi(s); err == nil {
		return float64(n)
	}
	return s
}
