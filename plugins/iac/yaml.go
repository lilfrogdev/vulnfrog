package main

import (
	"strconv"
	"strings"
)

type yamlLine struct {
	number, indent int
	text           string
	block          *string
}

type yamlParser struct {
	lines []yamlLine
}

func parseYAML(src string) ([]*node, error) {
	var docs []*node
	var p yamlParser
	raw := strings.Split(src, "\n")
	for i := 0; i <= len(raw); i++ {
		var line string
		if i < len(raw) {
			line, _ = yamlLineText(raw[i])
		}
		if i == len(raw) || line == "---" || line == "..." {
			if len(p.lines) != 0 {
				doc, err := p.block(0)
				if err != nil {
					return nil, err
				}
				if len(p.lines) > 0 {
					return nil, errSyntax
				}
				docs = append(docs, doc)
			}
			continue
		}
		if line == "" || strings.HasPrefix(line, "%YAML ") {
			continue
		}
		if strings.HasPrefix(strings.TrimLeft(line, " "), "\t") {
			return nil, errSyntax
		}
		number := i + 1
		text := strings.TrimLeft(line, " ")
		indent := len(line) - len(text)
		dashIndent := -1
		for count := 0; text == "-" || strings.HasPrefix(text, "- "); count++ {
			if count >= maxDepth {
				return nil, errDepth
			}
			dashIndent = indent
			p.lines = append(p.lines, yamlLine{number: number, indent: indent, text: "-"})
			text = strings.TrimLeft(text[1:], " ")
			indent = len(line) - len(text)
		}
		if text == "" {
			continue
		}
		item := yamlLine{number: number, indent: indent, text: text}
		_, value, isPair := yamlPair(text)
		blockIndent := indent
		if !isPair && dashIndent >= 0 {
			blockIndent = dashIndent
		}
		if len(value) > 0 && (value[0] == '|' || value[0] == '>') && strings.Trim(value[1:], "0123456789+-") == "" {
			start := i + 1
			for i+1 < len(raw) {
				next := raw[i+1]
				if strings.TrimSpace(next) != "" && len(next)-len(strings.TrimLeft(next, " ")) <= blockIndent {
					break
				}
				i++
			}
			sep := "\n"
			if value[0] == '>' {
				sep = " "
			}
			literal := strings.Join(raw[start:i+1], sep)
			item.block = &literal
		} else if strings.HasPrefix(value, "[") || strings.HasPrefix(value, "{") {
			_, depth := yamlLineText(value)
			if depth > 0 {
				var b strings.Builder
				b.WriteString(text)
				for depth > 0 && i+1 < len(raw) {
					i++
					more, delta := yamlLineText(raw[i])
					b.WriteByte('\n')
					b.WriteString(more)
					depth += delta
				}
				item.text = b.String()
			}
		}
		p.lines = append(p.lines, item)
	}
	return docs, nil
}

func yamlLineText(s string) (string, int) {
	depth := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\'':
			if i == 0 || strings.ContainsAny(s[i-1:i], " \t[{,:-") {
				end := quotedEnd(s[i:])
				if end < 0 {
					return strings.TrimRight(s, " \t\r"), depth
				}
				i += end - 1
			}
		case '#':
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimRight(s[:i], " \t"), depth
			}
		case '[', '{':
			depth++
		case ']', '}':
			depth--
		}
	}
	return strings.TrimRight(s, " \t\r"), depth
}

func quotedEnd(s string) int {
	for i := 1; i < len(s); i++ {
		if s[0] == '"' && s[i] == '\\' {
			i++
		} else if s[i] == s[0] {
			if s[0] == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return i + 1
		}
	}
	return -1
}

func yamlPair(s string) (string, string, bool) {
	start := 0
	switch s[0] {
	case '[', '{':
		return "", s, false
	case '"', '\'':
		start = quotedEnd(s)
		if start == -1 {
			return "", s, false
		}
	}
	for i := start; i < len(s); i++ {
		if s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t') {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true
		}
	}
	return "", s, false
}

func yamlScalar(s string) (string, error) {
	if s == "" {
		return "", errSyntax
	}
	switch s[0] {
	case '"':
		return unquoteYAMLDouble(s)
	case '\'':
		if quotedEnd(s) != len(s) {
			return "", errSyntax
		}
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'"), nil
	case '&', '!':
		return "", errSyntax
	case '*':
		if len(s) > 1 {
			return "", errSyntax
		}
	}
	return s, nil
}

func unquoteYAMLDouble(s string) (string, error) {
	if len(s) < 2 || s[len(s)-1] != '"' {
		return "", errSyntax
	}
	var b strings.Builder
	b.Grow(len(s))
	b.WriteByte('"')
	for i := 1; i < len(s)-1; i++ {
		if s[i] == '\\' && i+1 < len(s)-1 {
			if s[i+1] == '/' {
				b.WriteByte('/')
				i++
				continue
			}
			b.WriteByte('\\')
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return strconv.Unquote(b.String())
}

func (p *yamlParser) block(depth int) (*node, error) {
	first := p.lines[0]
	_, _, mapping := yamlPair(first.text)
	if !mapping && first.text != "-" {
		p.lines = p.lines[1:]
		return parseInline(first, first.text, depth)
	}
	if depth >= maxDepth {
		return nil, errDepth
	}
	n := &node{line: first.number, kind: '{'}
	if !mapping {
		n.kind = '['
	}
	seen := map[string]bool{}
	for len(p.lines) > 0 && p.lines[0].indent == first.indent {
		l := p.lines[0]
		if (l.text == "-") == mapping {
			break
		}
		p.lines = p.lines[1:]
		var key, value string
		var err error
		if mapping {
			var ok bool
			key, value, ok = yamlPair(l.text)
			if !ok {
				return nil, errSyntax
			}
			key, err = yamlScalar(key)
			if err != nil || seen[key] {
				return nil, errSyntax
			}
			seen[key] = true
		}
		var child *node
		switch {
		case value != "":
			child, err = parseInline(l, value, depth+1)
		case len(p.lines) > 0 && (p.lines[0].indent > l.indent ||
			mapping && p.lines[0].indent == l.indent && p.lines[0].text == "-"):
			child, err = p.block(depth + 1)
		default:
			child = &node{kind: 'n'}
		}
		if err != nil {
			return nil, err
		}
		n.add(key, l.number, child)
	}
	return n, nil
}

type flowParser struct {
	src  string
	line int
}

func parseInline(l yamlLine, text string, depth int) (*node, error) {
	if l.block != nil {
		return &node{line: l.number, text: *l.block}, nil
	}
	p := flowParser{text, l.number}
	n, err := p.value(depth, false)
	if err != nil {
		return nil, err
	}
	if p.space() != 0 {
		return nil, errSyntax
	}
	return n, nil
}

func (p *flowParser) space() byte {
	for len(p.src) > 0 {
		switch p.src[0] {
		case ' ', '\t', '\r':
		case '\n':
			p.line++
		default:
			return p.src[0]
		}
		p.src = p.src[1:]
	}
	return 0
}

func (p *flowParser) scalar(stops string) (string, error) {
	end := strings.IndexAny(p.src, stops)
	if end < 0 {
		end = len(p.src)
	}
	if len(p.src) > 0 && (p.src[0] == '"' || p.src[0] == '\'') {
		end = quotedEnd(p.src)
	}
	if end <= 0 {
		return "", errSyntax
	}
	raw := p.src[:end]
	p.src = p.src[end:]
	p.line += strings.Count(raw, "\n")
	return yamlScalar(strings.TrimSpace(raw))
}

func (p *flowParser) value(depth int, flow bool) (*node, error) {
	open := p.space()
	n := &node{line: p.line}
	if open != '[' && open != '{' {
		stops := ""
		if flow {
			stops = ",}]"
		}
		text, err := p.scalar(stops)
		if err != nil {
			return nil, errSyntax
		}
		n.text = text
		return n, nil
	}
	if depth >= maxDepth {
		return nil, errDepth
	}
	n.kind = open
	close := byte(']')
	if open == '{' {
		close = '}'
	}
	p.src = p.src[1:]
	seen := map[string]bool{}
	for p.space() != close {
		line := p.line
		var key string
		if open == '{' {
			var err error
			key, err = p.scalar(":,{}[]")
			if err != nil || p.space() != ':' || seen[key] {
				return nil, errSyntax
			}
			seen[key] = true
			p.src = p.src[1:]
		}
		child, err := p.value(depth+1, true)
		if err != nil {
			return nil, err
		}
		n.add(key, line, child)
		if p.space() == close {
			break
		}
		if p.space() != ',' {
			return nil, errSyntax
		}
		p.src = p.src[1:]
	}
	p.src = p.src[1:]
	return n, nil
}
