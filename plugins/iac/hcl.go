package main

import (
	"strconv"
	"strings"
)

type token struct {
	kind byte
	text string
	line int
}

type hclParser struct {
	src  string
	line int
	tok  token
	err  error
}

func parseHCL(src string) (*node, error) {
	p := hclParser{src: src, line: 1}
	p.next()
	body := p.body(0)
	if p.err == nil && p.tok.kind != 0 {
		return nil, errSyntax
	}
	return body, p.err
}

func (p *hclParser) take(n int) string {
	s := p.src[:n]
	p.line += strings.Count(s, "\n")
	p.src = p.src[n:]
	return s
}

func (p *hclParser) next() token {
	prev := p.tok
	if p.err == nil {
		p.tok, p.err = p.lex()
	}
	if p.err != nil {
		p.tok = token{}
	}
	return prev
}

func (p *hclParser) lex() (token, error) {
	for len(p.src) > 0 {
		switch {
		case strings.ContainsAny(p.src[:1], " \t\r\n"):
			p.take(1)
		case p.src[0] == '#' || strings.HasPrefix(p.src, "//"):
			comment, _, _ := strings.Cut(p.src, "\n")
			p.take(len(comment))
		case strings.HasPrefix(p.src, "/*"):
			end := strings.Index(p.src[2:], "*/")
			if end < 0 {
				return token{}, errSyntax
			}
			p.take(end + 4)
		default:
			return p.atom()
		}
	}
	return token{}, nil
}

func (p *hclParser) atom() (token, error) {
	t := token{kind: 'w', line: p.line}
	switch {
	case p.src[0] == '"':
		templated := false
		for i := 1; i < len(p.src); i++ {
			switch p.src[i] {
			case '\n':
				return token{}, errSyntax
			case '\\':
				i++
			case '$', '%':
				if i+1 < len(p.src) && p.src[i+1] == '{' {
					end, err := templateEnd(p.src[i+2:])
					if err != nil {
						return token{}, err
					}
					templated = true
					i += end + 2
				}
			case '"':
				if templated {
					t.kind, t.text = 't', p.take(i+1)
					return t, nil
				}
				text, err := strconv.Unquote(p.take(i + 1))
				if err != nil {
					return token{}, errSyntax
				}
				t.kind, t.text = 's', text
				return t, nil
			}
		}
		return token{}, errSyntax
	case strings.HasPrefix(p.src, "<<"):
		header, _, ok := strings.Cut(p.src, "\n")
		indented := strings.HasPrefix(header[2:], "-")
		marker := strings.TrimSpace(strings.TrimPrefix(header[2:], "-"))
		if !ok || marker == "" {
			return token{}, errSyntax
		}
		p.take(len(header) + 1)
		t.kind, t.line = 'h', p.line
		body := p.src
		for len(p.src) > 0 {
			line, _, newline := strings.Cut(p.src, "\n")
			matched := strings.TrimRight(line, " \t\r") == marker
			if indented {
				matched = strings.TrimSpace(line) == marker
			}
			if matched {
				text := body[:len(body)-len(p.src)]
				if indented {
					text = dedentHeredoc(text)
				}
				t.text = text
				p.take(len(line))
				return t, nil
			}
			if !newline {
				break
			}
			p.take(len(line) + 1)
		}
		return token{}, errSyntax
	case strings.HasPrefix(p.src, "=="), strings.HasPrefix(p.src, "!="),
		strings.HasPrefix(p.src, "<="), strings.HasPrefix(p.src, ">="),
		strings.HasPrefix(p.src, "&&"), strings.HasPrefix(p.src, "||"):
		t.kind, t.text = 'o', p.take(2)
	case strings.ContainsAny(p.src[:1], "+*/%<>!"):
		t.kind, t.text = 'o', p.take(1)
	case p.src[0] == '-' && (len(p.src) == 1 || strings.ContainsAny(p.src[1:2], " \t\r\n(")):
		t.kind, t.text = 'o', p.take(1)
	case strings.ContainsAny(p.src[:1], "{}[](),:=?"):
		t.kind = p.src[0]
		t.text = p.take(1)
	default:
		i := 0
		for i < len(p.src) && !strings.ContainsAny(p.src[i:i+1], " \t\r\n{}[](),:=?\"#+*/%<>!&|") &&
			!strings.HasPrefix(p.src[i:], "//") && !strings.HasPrefix(p.src[i:], "/*") {
			i++
		}
		if i == 0 {
			return token{}, errSyntax
		}
		t.text = p.take(i)
	}
	return t, nil
}

func templateEnd(s string) (int, error) {
	depth := 1
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"':
			end := quotedEnd(s[i:])
			if end < 0 {
				return 0, errSyntax
			}
			i += end - 1
		case '{':
			depth++
			if depth > maxDepth {
				return 0, errDepth
			}
		case '}':
			depth--
			if depth == 0 {
				return i, nil
			}
		}
	}
	return 0, errSyntax
}

func (p *hclParser) expect(kind byte) {
	if p.err == nil && p.tok.kind != kind {
		p.err = errSyntax
	}
	p.next()
}

func (p *hclParser) body(depth int) *node {
	n := &node{kind: '{', line: p.tok.line}
	if depth > maxDepth {
		p.err = errDepth
		return n
	}
	attrs := map[string]bool{}
	for p.err == nil && p.tok.kind != '}' && p.tok.kind != 0 {
		key := p.next()
		if key.kind != 'w' && key.kind != 's' {
			p.err = errSyntax
			break
		}
		var v *node
		if p.tok.kind == '=' || p.tok.kind == ':' {
			if attrs[key.text] {
				p.err = errSyntax
				break
			}
			attrs[key.text] = true
			p.next()
			v = p.value(depth)
		} else {
			var labels []string
			for p.tok.kind == 's' || p.tok.kind == 'w' {
				labels = append(labels, p.next().text)
			}
			p.expect('{')
			v = p.body(depth + 1)
			p.expect('}')
			v.labels = labels
		}
		if key.text == "dynamic" && len(v.labels) == 1 {
			for _, content := range v.fields("content") {
				n.add(v.labels[0], content.line, content)
			}
		} else {
			n.add(key.text, key.line, v)
		}
		if p.tok.kind == ',' {
			p.next()
		}
	}
	return n
}

func dedentHeredoc(s string) string {
	lines := strings.Split(s, "\n")
	minIndent := -1
	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if minIndent < 0 || indent < minIndent {
			minIndent = indent
		}
	}
	if minIndent <= 0 {
		return s
	}
	for i, line := range lines {
		if len(line) >= minIndent && strings.TrimSpace(line) != "" {
			lines[i] = line[minIndent:]
		}
	}
	return strings.Join(lines, "\n")
}

func (p *hclParser) value(depth int) *node {
	n := p.postfix(depth)
	for p.err == nil && p.tok.kind == 'o' {
		if depth >= maxDepth {
			p.err = errDepth
			return n
		}
		p.next()
		p.postfix(depth + 1)
		n = &node{kind: '?', line: n.line}
	}
	if p.err == nil && p.tok.kind == '?' {
		if depth >= maxDepth {
			p.err = errDepth
			return n
		}
		p.next()
		p.value(depth + 1)
		p.expect(':')
		p.value(depth + 1)
		n = &node{kind: '?', line: n.line}
	}
	return n
}

func (p *hclParser) postfix(depth int) *node {
	n := p.primary(depth)
	for p.err == nil && p.tok.kind == '[' {
		if depth >= maxDepth {
			p.err = errDepth
			return n
		}
		p.next()
		p.value(depth + 1)
		p.expect(']')
		if p.tok.kind == 'w' && strings.HasPrefix(p.tok.text, ".") {
			p.next()
		}
		n = &node{kind: '?', line: n.line}
	}
	return n
}

func (p *hclParser) primary(depth int) *node {
	t := p.next()
	n := &node{line: t.line, valueLine: t.line}
	switch t.kind {
	case 'o':
		if t.text != "!" && t.text != "-" {
			if p.err == nil {
				p.err = errSyntax
			}
			return n
		}
		if depth >= maxDepth {
			p.err = errDepth
			return n
		}
		p.postfix(depth + 1)
		n.kind = '?'
	case '(':
		if depth >= maxDepth {
			p.err = errDepth
			return n
		}
		n = p.value(depth + 1)
		p.expect(')')
	case '{':
		n = p.body(depth + 1)
		n.line = t.line
		p.expect('}')
	case '[':
		if depth >= maxDepth {
			p.err = errDepth
			return n
		}
		n.kind = '['
		for p.err == nil && p.tok.kind != ']' {
			child := p.value(depth + 1)
			n.children = append(n.children, child)
			if p.tok.kind != ',' {
				break
			}
			p.next()
		}
		p.expect(']')
	case 'w', 's', 'h', 't':
		n.text, n.kind = t.text, t.kind
		if t.kind == 'w' && p.tok.kind == '(' {
			if depth >= maxDepth {
				p.err = errDepth
				return n
			}
			p.next()
			var args []*node
			for p.err == nil && p.tok.kind != ')' {
				args = append(args, p.value(depth+1))
				if p.tok.kind != ',' {
					break
				}
				p.next()
			}
			p.expect(')')
			switch t.text {
			case "jsonencode", "toset", "tolist":
				if len(args) > 0 {
					n = args[0]
				}
			case "concat":
				merged := &node{kind: '[', line: t.line, valueLine: t.line}
				for _, arg := range args {
					merged.children = append(merged.children, arg.list()...)
				}
				n = merged
			default:
				n = &node{kind: '?', line: t.line, valueLine: t.line}
			}
		}
	default:
		if p.err == nil {
			p.err = errSyntax
		}
	}
	return n
}
