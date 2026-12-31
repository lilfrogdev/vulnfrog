package main

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
)

const maxDepth = 32

var (
	errSyntax = errors.New("invalid syntax")
	errDepth  = errors.New("parser nesting exceeds 32")
)

// Preserve field order, duplicate HCL blocks and source positions across all three syntaxes.
type node struct {
	key, text string
	line      int
	valueLine int
	kind      byte
	labels    []string
	children  []*node
}

func (n *node) add(key string, line int, v *node) {
	v.key, v.line = key, line
	n.children = append(n.children, v)
}

func (n *node) get(path ...string) *node {
	for _, key := range path {
		if n == nil {
			return nil
		}
		var found *node
		for _, v := range n.children {
			if v.key == key {
				found = v
				break
			}
		}
		n = found
	}
	return n
}

func (n *node) str() string {
	if n == nil {
		return ""
	}
	return n.text
}

func (n *node) is(values ...string) bool {
	if n != nil {
		for _, v := range values {
			if strings.EqualFold(n.text, v) {
				return true
			}
		}
	}
	return false
}

func (n *node) list() []*node {
	if n == nil || n.kind == 'n' {
		return nil
	}
	if n.kind == '[' {
		return n.children
	}
	return []*node{n}
}

func (n *node) fields(keys ...string) []*node {
	var out []*node
	if n != nil {
		for _, child := range n.children {
			for _, key := range keys {
				if child.key == key {
					out = append(out, child.list()...)
				}
			}
		}
	}
	return out
}

func (n *node) match(values ...string) *node {
	for _, v := range n.list() {
		if v.is(values...) {
			return v
		}
	}
	return nil
}

type jsonParser struct {
	dec    *json.Decoder
	src    string
	line   int
	offset int64
}

func parseJSON(src string, line int) (*node, error) {
	p := jsonParser{dec: json.NewDecoder(strings.NewReader(src)), src: src, line: line}
	p.dec.UseNumber()
	n, err := p.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := p.dec.Token(); err != io.EOF {
		return nil, errSyntax
	}
	return n, nil
}

func (p *jsonParser) token() (json.Token, error) {
	t, err := p.dec.Token()
	if err != nil {
		return nil, errSyntax
	}
	p.line += strings.Count(p.src[p.offset:p.dec.InputOffset()], "\n")
	p.offset = p.dec.InputOffset()
	return t, nil
}

func (p *jsonParser) value(depth int) (*node, error) {
	t, err := p.token()
	if err != nil {
		return nil, err
	}
	n := &node{line: p.line, valueLine: p.line}
	switch v := t.(type) {
	case json.Delim:
		if depth >= maxDepth {
			return nil, errDepth
		}
		n.kind = byte(v)
		seen := map[string]bool{}
		for p.dec.More() {
			var key string
			var line int
			if v == '{' {
				k, err := p.token()
				if err != nil {
					return nil, err
				}
				var ok bool
				key, ok = k.(string)
				if !ok || seen[key] {
					return nil, errSyntax
				}
				seen[key], line = true, p.line
			}
			child, err := p.value(depth + 1)
			if err != nil {
				return nil, err
			}
			if v == '[' {
				line = child.line
			}
			n.add(key, line, child)
		}
		_, err = p.token()
	case string:
		n.text = v
	case bool:
		if v {
			n.text = "true"
		} else {
			n.text = "false"
		}
	case json.Number:
		n.text = v.String()
	case nil:
		n.kind = 'n'
	}
	return n, err
}
