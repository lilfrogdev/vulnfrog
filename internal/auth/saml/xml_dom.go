package saml

import (
	"bytes"
	"compress/flate"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	MaxXMLBytes      = 512 << 10
	MaxBase64Bytes   = 768 << 10
	MaxInflatedBytes = 512 << 10
	MaxXMLDepth      = 64
	MaxXMLElements   = 4096
	MaxXMLAttrs      = 128

	xmlNamespaceURI   = "http://www.w3.org/XML/1998/namespace"
	xmlnsNamespaceURI = "http://www.w3.org/2000/xmlns/"
)

type xmlNodeKind uint8

const (
	xmlElementNode xmlNodeKind = iota + 1
	xmlTextNode
)

type xmlAttr struct {
	Prefix string
	Local  string
	NS     string
	QName  string
	Value  string
}

type xmlNode struct {
	kind     xmlNodeKind
	prefix   string
	local    string
	ns       string
	qname    string
	attrs    []xmlAttr
	nsDecls  map[string]string
	children []*xmlNode
	text     string
	parent   *xmlNode
}

func (n *xmlNode) attr(local string) (string, bool) {
	for _, a := range n.attrs {
		if a.NS == "" && a.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

func (n *xmlNode) attrNS(ns, local string) (string, bool) {
	for _, a := range n.attrs {
		if a.NS == ns && a.Local == local {
			return a.Value, true
		}
	}
	return "", false
}

func (n *xmlNode) textOnly() (string, error) {
	var b strings.Builder
	for _, c := range n.children {
		switch c.kind {
		case xmlTextNode:
			b.WriteString(c.text)
		case xmlElementNode:
			return "", fmt.Errorf("%w: nested element in text node", ErrSAMLInvalidXML)
		}
	}
	return b.String(), nil
}

func (n *xmlNode) appendText(s string) {
	if s == "" {
		return
	}
	if len(n.children) > 0 {
		last := n.children[len(n.children)-1]
		if last.kind == xmlTextNode {
			var b strings.Builder
			b.Grow(len(last.text) + len(s))
			b.WriteString(last.text)
			b.WriteString(s)
			last.text = b.String()
			return
		}
	}
	n.children = append(n.children, &xmlNode{kind: xmlTextNode, text: s, parent: n})
}

func (n *xmlNode) appendChild(c *xmlNode) {
	c.parent = n
	n.children = append(n.children, c)
}

func childElements(n *xmlNode, ns, local string) []*xmlNode {
	var out []*xmlNode
	if n == nil {
		return out
	}
	for _, c := range n.children {
		if c.kind == xmlElementNode && c.ns == ns && c.local == local {
			out = append(out, c)
		}
	}
	return out
}

func childElement(n *xmlNode, ns, local string) *xmlNode {
	kids := childElements(n, ns, local)
	if len(kids) != 1 {
		return nil
	}
	return kids[0]
}

func walkElements(n *xmlNode, fn func(*xmlNode) error) error {
	if n == nil || n.kind != xmlElementNode {
		return nil
	}
	if err := fn(n); err != nil {
		return err
	}
	for _, c := range n.children {
		if c.kind == xmlElementNode {
			if err := walkElements(c, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func lookupNS(n *xmlNode, prefix string) string {
	if prefix == "xml" {
		return xmlNamespaceURI
	}
	for cur := n; cur != nil; cur = cur.parent {
		if cur.nsDecls != nil {
			if v, ok := cur.nsDecls[prefix]; ok {
				return v
			}
		}
	}
	return ""
}

func parseXML(data []byte, allowComments bool) (*xmlNode, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: empty input", ErrSAMLInvalidXML)
	}
	if len(data) > MaxXMLBytes {
		return nil, fmt.Errorf("%w: xml exceeds size cap", ErrSAMLInvalidXML)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, fmt.Errorf("%w: nul byte", ErrSAMLInvalidXML)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid utf-8", ErrSAMLInvalidXML)
	}
	if err := validateInputChars(data); err != nil {
		return nil, err
	}
	p := &xmlParser{src: data, allowComments: allowComments}
	if bytes.HasPrefix(data, []byte("<?")) {
		if bytes.HasPrefix(data, []byte("<?xml")) && len(data) > 5 && isXMLSpaceByte(data[5]) {
			if err := p.parseXMLDecl(); err != nil {
				return nil, err
			}
		} else {
			return nil, fmt.Errorf("%w: processing instruction not allowed", ErrSAMLInvalidXML)
		}
	}
	if err := p.skipMisc(); err != nil {
		return nil, err
	}
	if p.pos >= len(p.src) || p.src[p.pos] != '<' {
		return nil, fmt.Errorf("%w: missing root element", ErrSAMLInvalidXML)
	}
	root, err := p.parseElement(nil, 1)
	if err != nil {
		return nil, err
	}
	for {
		if err := p.skipMisc(); err != nil {
			return nil, err
		}
		if p.pos >= len(p.src) {
			break
		}
		return nil, fmt.Errorf("%w: trailing content", ErrSAMLInvalidXML)
	}
	return root, nil
}

func validateInputChars(data []byte) error {
	for i := 0; i < len(data); {
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			return fmt.Errorf("%w: invalid utf-8", ErrSAMLInvalidXML)
		}
		if !isXMLChar(r) {
			return fmt.Errorf("%w: invalid xml character", ErrSAMLInvalidXML)
		}
		i += size
	}
	return nil
}

func isXMLChar(r rune) bool {
	return r == 0x9 || r == 0xA || r == 0xD ||
		(r >= 0x20 && r <= 0xD7FF) ||
		(r >= 0xE000 && r <= 0xFFFD) ||
		(r >= 0x10000 && r <= 0x10FFFF)
}

type xmlParser struct {
	src           []byte
	pos           int
	allowComments bool
	elements      int
}

func (p *xmlParser) parseXMLDecl() error {
	if p.pos != 0 || !bytes.HasPrefix(p.src, []byte("<?xml")) {
		return fmt.Errorf("%w: invalid xml declaration", ErrSAMLInvalidXML)
	}
	p.pos = 5
	seenVersion := false
	seenEncoding := false
	seenStandalone := false
	for {
		sp := p.skipSpace()
		if p.pos+1 < len(p.src) && p.src[p.pos] == '?' && p.src[p.pos+1] == '>' {
			p.pos += 2
			if !seenVersion {
				return fmt.Errorf("%w: xml declaration missing version", ErrSAMLInvalidXML)
			}
			return nil
		}
		if p.pos >= len(p.src) {
			return fmt.Errorf("%w: unterminated xml declaration", ErrSAMLInvalidXML)
		}
		if !sp {
			return fmt.Errorf("%w: malformed xml declaration", ErrSAMLInvalidXML)
		}
		name, err := p.parseNameToken()
		if err != nil {
			return err
		}
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return fmt.Errorf("%w: malformed xml declaration", ErrSAMLInvalidXML)
		}
		p.pos++
		p.skipSpace()
		if p.pos >= len(p.src) || (p.src[p.pos] != '"' && p.src[p.pos] != '\'') {
			return fmt.Errorf("%w: malformed xml declaration", ErrSAMLInvalidXML)
		}
		quote := p.src[p.pos]
		p.pos++
		start := p.pos
		for p.pos < len(p.src) && p.src[p.pos] != quote {
			p.pos++
		}
		if p.pos >= len(p.src) {
			return fmt.Errorf("%w: unterminated xml declaration", ErrSAMLInvalidXML)
		}
		val := string(p.src[start:p.pos])
		p.pos++
		switch name {
		case "version":
			if seenVersion || seenEncoding || seenStandalone || val != "1.0" {
				return fmt.Errorf("%w: invalid xml version", ErrSAMLInvalidXML)
			}
			seenVersion = true
		case "encoding":
			if !seenVersion || seenEncoding || seenStandalone || !strings.EqualFold(val, "UTF-8") {
				return fmt.Errorf("%w: invalid xml encoding", ErrSAMLInvalidXML)
			}
			seenEncoding = true
		case "standalone":
			if !seenVersion || seenStandalone || (val != "yes" && val != "no") {
				return fmt.Errorf("%w: invalid xml standalone", ErrSAMLInvalidXML)
			}
			seenStandalone = true
		default:
			return fmt.Errorf("%w: unknown xml declaration attribute", ErrSAMLInvalidXML)
		}
	}
}

func (p *xmlParser) parseElement(parent *xmlNode, depth int) (*xmlNode, error) {
	if depth > MaxXMLDepth {
		return nil, fmt.Errorf("%w: max depth exceeded", ErrSAMLInvalidXML)
	}
	if p.pos >= len(p.src) || p.src[p.pos] != '<' {
		return nil, fmt.Errorf("%w: expected element", ErrSAMLInvalidXML)
	}
	p.pos++
	if p.pos >= len(p.src) || p.src[p.pos] == '/' || p.src[p.pos] == '!' || p.src[p.pos] == '?' {
		return nil, fmt.Errorf("%w: invalid element start", ErrSAMLInvalidXML)
	}
	p.elements++
	if p.elements > MaxXMLElements {
		return nil, fmt.Errorf("%w: max elements exceeded", ErrSAMLInvalidXML)
	}
	name, err := p.parseNameToken()
	if err != nil {
		return nil, err
	}
	ep, el, err := parseQName(name)
	if err != nil {
		return nil, err
	}
	if ep == "xmlns" {
		return nil, fmt.Errorf("%w: invalid element prefix", ErrSAMLInvalidXML)
	}
	node := &xmlNode{kind: xmlElementNode, qname: name, parent: parent, prefix: ep, local: el}
	type rawAttr struct {
		name  string
		value string
	}
	var rawAttrs []rawAttr
	seenQName := make(map[string]bool)
	selfClosing := false
	for {
		hadSpace := p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unterminated start tag", ErrSAMLInvalidXML)
		}
		if p.src[p.pos] == '>' {
			p.pos++
			break
		}
		if p.src[p.pos] == '/' {
			if p.pos+1 < len(p.src) && p.src[p.pos+1] == '>' {
				p.pos += 2
				selfClosing = true
				break
			}
			return nil, fmt.Errorf("%w: malformed start tag", ErrSAMLInvalidXML)
		}
		if !hadSpace {
			return nil, fmt.Errorf("%w: missing whitespace between attributes", ErrSAMLInvalidXML)
		}
		if len(rawAttrs) >= MaxXMLAttrs {
			return nil, fmt.Errorf("%w: max attributes exceeded", ErrSAMLInvalidXML)
		}
		aname, err := p.parseNameToken()
		if err != nil {
			return nil, err
		}
		if !isValidRawAttrName(aname) {
			return nil, fmt.Errorf("%w: invalid attribute name", ErrSAMLInvalidXML)
		}
		if seenQName[aname] {
			return nil, fmt.Errorf("%w: duplicate attribute", ErrSAMLInvalidXML)
		}
		seenQName[aname] = true
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != '=' {
			return nil, fmt.Errorf("%w: malformed attribute", ErrSAMLInvalidXML)
		}
		p.pos++
		p.skipSpace()
		if p.pos >= len(p.src) || (p.src[p.pos] != '"' && p.src[p.pos] != '\'') {
			return nil, fmt.Errorf("%w: malformed attribute value", ErrSAMLInvalidXML)
		}
		quote := p.src[p.pos]
		p.pos++
		start := p.pos
		for p.pos < len(p.src) && p.src[p.pos] != quote {
			if p.src[p.pos] == '<' {
				return nil, fmt.Errorf("%w: '<' in attribute value", ErrSAMLInvalidXML)
			}
			p.pos++
		}
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unterminated attribute value", ErrSAMLInvalidXML)
		}
		rawVal := string(p.src[start:p.pos])
		p.pos++
		val, err := decodeXMLValue(rawVal, true)
		if err != nil {
			return nil, err
		}
		rawAttrs = append(rawAttrs, rawAttr{name: aname, value: val})
	}
	for _, ra := range rawAttrs {
		if ra.name == "xmlns" || strings.HasPrefix(ra.name, "xmlns:") {
			if node.nsDecls == nil {
				node.nsDecls = make(map[string]string)
			}
			if ra.name == "xmlns" {
				if ra.value == xmlNamespaceURI || ra.value == xmlnsNamespaceURI {
					return nil, fmt.Errorf("%w: reserved namespace binding", ErrSAMLInvalidXML)
				}
				node.nsDecls[""] = ra.value
				continue
			}
			pfx := ra.name[len("xmlns:"):]
			if !isValidNCName(pfx) || pfx == "xmlns" {
				return nil, fmt.Errorf("%w: invalid namespace prefix", ErrSAMLInvalidXML)
			}
			if pfx == "xml" {
				if ra.value != xmlNamespaceURI {
					return nil, fmt.Errorf("%w: invalid xml prefix binding", ErrSAMLInvalidXML)
				}
				node.nsDecls[pfx] = ra.value
				continue
			}
			if ra.value == "" || ra.value == xmlNamespaceURI || ra.value == xmlnsNamespaceURI {
				return nil, fmt.Errorf("%w: invalid namespace binding", ErrSAMLInvalidXML)
			}
			node.nsDecls[pfx] = ra.value
		}
	}
	if ep == "" {
		node.ns = lookupNS(node, "")
	} else {
		node.ns = lookupNS(node, ep)
		if node.ns == "" {
			return nil, fmt.Errorf("%w: unbound element prefix", ErrSAMLInvalidXML)
		}
	}
	seenExpanded := make(map[string]bool)
	for _, ra := range rawAttrs {
		if ra.name == "xmlns" || strings.HasPrefix(ra.name, "xmlns:") {
			continue
		}
		ap, al, err := parseQName(ra.name)
		if err != nil {
			return nil, err
		}
		var ns string
		if ap != "" {
			ns = lookupNS(node, ap)
			if ns == "" {
				return nil, fmt.Errorf("%w: unbound attribute prefix", ErrSAMLInvalidXML)
			}
		}
		key := ns + "\x00" + al
		if seenExpanded[key] {
			return nil, fmt.Errorf("%w: duplicate expanded attribute", ErrSAMLInvalidXML)
		}
		seenExpanded[key] = true
		node.attrs = append(node.attrs, xmlAttr{Prefix: ap, Local: al, NS: ns, QName: ra.name, Value: ra.value})
	}
	if selfClosing {
		return node, nil
	}
	var textBuf strings.Builder
	flushText := func() {
		if textBuf.Len() == 0 {
			return
		}
		node.appendText(textBuf.String())
		textBuf.Reset()
	}
	for {
		if p.pos >= len(p.src) {
			return nil, fmt.Errorf("%w: unclosed element", ErrSAMLInvalidXML)
		}
		if p.src[p.pos] == '<' {
			if p.pos+1 >= len(p.src) {
				return nil, fmt.Errorf("%w: malformed markup", ErrSAMLInvalidXML)
			}
			switch p.src[p.pos+1] {
			case '/':
				p.pos += 2
				endName, err := p.parseNameToken()
				if err != nil {
					return nil, err
				}
				if endName != node.qname {
					return nil, fmt.Errorf("%w: mismatched end tag", ErrSAMLInvalidXML)
				}
				p.skipSpace()
				if p.pos >= len(p.src) || p.src[p.pos] != '>' {
					return nil, fmt.Errorf("%w: malformed end tag", ErrSAMLInvalidXML)
				}
				flushText()
				p.pos++
				return node, nil
			case '!':
				if bytes.HasPrefix(p.src[p.pos:], []byte("<!--")) {
					if !p.allowComments {
						return nil, fmt.Errorf("%w: comments not allowed", ErrSAMLInvalidXML)
					}
					if err := p.skipComment(); err != nil {
						return nil, err
					}
					continue
				}
				if bytes.HasPrefix(p.src[p.pos:], []byte("<![CDATA[")) {
					p.pos += len("<![CDATA[")
					end := bytes.Index(p.src[p.pos:], []byte("]]>"))
					if end < 0 {
						return nil, fmt.Errorf("%w: unterminated cdata", ErrSAMLInvalidXML)
					}
					raw := normalizeLineEndings(string(p.src[p.pos : p.pos+end]))
					p.pos += end + len("]]>")
					textBuf.WriteString(raw)
					continue
				}
				return nil, fmt.Errorf("%w: forbidden markup declaration", ErrSAMLInvalidXML)
			case '?':
				return nil, fmt.Errorf("%w: processing instruction not allowed", ErrSAMLInvalidXML)
			default:
				flushText()
				child, err := p.parseElement(node, depth+1)
				if err != nil {
					return nil, err
				}
				node.appendChild(child)
				continue
			}
		}
		start := p.pos
		for p.pos < len(p.src) && p.src[p.pos] != '<' {
			p.pos++
		}
		chunk := string(p.src[start:p.pos])
		if strings.Contains(chunk, "]]>") {
			return nil, fmt.Errorf("%w: invalid cdata end in text", ErrSAMLInvalidXML)
		}
		decoded, err := decodeXMLValue(chunk, false)
		if err != nil {
			return nil, err
		}
		textBuf.WriteString(decoded)
	}
}

func (p *xmlParser) skipMisc() error {
	for {
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil
		}
		if bytes.HasPrefix(p.src[p.pos:], []byte("<!--")) {
			if !p.allowComments {
				return fmt.Errorf("%w: comments not allowed", ErrSAMLInvalidXML)
			}
			if err := p.skipComment(); err != nil {
				return err
			}
			continue
		}
		if bytes.HasPrefix(p.src[p.pos:], []byte("<?")) {
			return fmt.Errorf("%w: processing instruction not allowed", ErrSAMLInvalidXML)
		}
		if p.pos > 0 && p.src[p.pos] == '<' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '!' {
			return fmt.Errorf("%w: forbidden markup declaration", ErrSAMLInvalidXML)
		}
		return nil
	}
}

func (p *xmlParser) skipComment() error {
	if !bytes.HasPrefix(p.src[p.pos:], []byte("<!--")) {
		return fmt.Errorf("%w: malformed comment", ErrSAMLInvalidXML)
	}
	start := p.pos + 4
	end := bytes.Index(p.src[start:], []byte("-->"))
	if end < 0 {
		return fmt.Errorf("%w: unterminated comment", ErrSAMLInvalidXML)
	}
	body := p.src[start : start+end]
	if bytes.Contains(body, []byte("--")) || bytes.HasSuffix(body, []byte("-")) {
		return fmt.Errorf("%w: invalid comment", ErrSAMLInvalidXML)
	}
	p.pos = start + end + 3
	return nil
}

func (p *xmlParser) skipSpace() bool {
	start := p.pos
	for p.pos < len(p.src) && isXMLSpaceByte(p.src[p.pos]) {
		p.pos++
	}
	return p.pos > start
}

func (p *xmlParser) parseNameToken() (string, error) {
	start := p.pos
	for p.pos < len(p.src) {
		b := p.src[p.pos]
		if isXMLSpaceByte(b) || b == '/' || b == '>' || b == '=' || b == '<' || b == '"' || b == '\'' {
			break
		}
		p.pos++
	}
	if p.pos == start {
		return "", fmt.Errorf("%w: expected name", ErrSAMLInvalidXML)
	}
	return string(p.src[start:p.pos]), nil
}

func isXMLSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

func isValidRawAttrName(name string) bool {
	if name == "xmlns" {
		return true
	}
	if strings.HasPrefix(name, "xmlns:") {
		return isValidNCName(name[len("xmlns:"):])
	}
	_, _, err := parseQName(name)
	return err == nil
}

func parseQName(s string) (string, string, error) {
	if s == "" {
		return "", "", fmt.Errorf("%w: empty name", ErrSAMLInvalidXML)
	}
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		if !isValidNCName(s) {
			return "", "", fmt.Errorf("%w: invalid name", ErrSAMLInvalidXML)
		}
		return "", s, nil
	}
	if strings.IndexByte(s[idx+1:], ':') >= 0 {
		return "", "", fmt.Errorf("%w: invalid qname", ErrSAMLInvalidXML)
	}
	prefix := s[:idx]
	local := s[idx+1:]
	if !isValidNCName(prefix) || !isValidNCName(local) {
		return "", "", fmt.Errorf("%w: invalid qname", ErrSAMLInvalidXML)
	}
	return prefix, local, nil
}

func isValidNCName(s string) bool {
	if s == "" {
		return false
	}
	first := true
	for _, r := range s {
		if r == ':' || !isXMLChar(r) {
			return false
		}
		if first {
			if !isNCNameStart(r) {
				return false
			}
			first = false
			continue
		}
		if !isNCNameChar(r) {
			return false
		}
	}
	return true
}

func isNCNameStart(r rune) bool {
	if r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
		return true
	}
	if r < 0x80 {
		return false
	}
	return unicode.IsLetter(r) || unicode.Is(unicode.Nl, r)
}

func isNCNameChar(r rune) bool {
	if isNCNameStart(r) || (r >= '0' && r <= '9') || r == '-' || r == '.' || r == 0xB7 {
		return true
	}
	if r < 0x80 {
		return false
	}
	return unicode.IsDigit(r) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Mc, r) || unicode.Is(unicode.Pc, r) || unicode.Is(unicode.Lm, r)
}

func normalizeLineEndings(s string) string {
	if !strings.ContainsRune(s, '\r') {
		return s
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func decodeXMLValue(raw string, attr bool) (string, error) {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); {
		c := raw[i]
		switch c {
		case '&':
			semi := strings.IndexByte(raw[i:], ';')
			if semi <= 1 || semi > 32 {
				return "", fmt.Errorf("%w: malformed entity reference", ErrSAMLInvalidXML)
			}
			ref := raw[i+1 : i+semi]
			if strings.HasPrefix(ref, "#") {
				var val int64
				var err error
				if len(ref) > 2 && ref[1] == 'x' {
					if len(ref) < 3 {
						return "", fmt.Errorf("%w: invalid char reference", ErrSAMLInvalidXML)
					}
					val, err = strconv.ParseInt(ref[2:], 16, 32)
				} else {
					if len(ref) < 2 {
						return "", fmt.Errorf("%w: invalid char reference", ErrSAMLInvalidXML)
					}
					val, err = strconv.ParseInt(ref[1:], 10, 32)
				}
				if err != nil {
					return "", fmt.Errorf("%w: invalid char reference", ErrSAMLInvalidXML)
				}
				r := rune(val)
				if !isXMLChar(r) {
					return "", fmt.Errorf("%w: invalid char reference value", ErrSAMLInvalidXML)
				}
				b.WriteRune(r)
			} else {
				switch ref {
				case "amp":
					b.WriteByte('&')
				case "lt":
					b.WriteByte('<')
				case "gt":
					b.WriteByte('>')
				case "quot":
					b.WriteByte('"')
				case "apos":
					b.WriteByte('\'')
				default:
					return "", fmt.Errorf("%w: unknown entity reference", ErrSAMLInvalidXML)
				}
			}
			i += semi + 1
		case '\r':
			if i+1 < len(raw) && raw[i+1] == '\n' {
				i++
			}
			if attr {
				b.WriteByte(' ')
			} else {
				b.WriteByte('\n')
			}
			i++
		case '\n', '\t':
			if attr {
				b.WriteByte(' ')
			} else {
				b.WriteByte(c)
			}
			i++
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String(), nil
}

func DecodeSAMLResponseBase64(encoded string) ([]byte, error) {
	if len(encoded) > MaxBase64Bytes {
		return nil, fmt.Errorf("%w: base64 exceeds size cap", ErrSAMLInvalidXML)
	}
	var b strings.Builder
	for i := 0; i < len(encoded); i++ {
		c := encoded[i]
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			b.WriteByte(c)
		}
	}
	s := b.String()
	if len(s) == 0 {
		return nil, fmt.Errorf("%w: empty base64", ErrSAMLInvalidXML)
	}
	if len(s) > MaxBase64Bytes {
		return nil, fmt.Errorf("%w: base64 exceeds size cap", ErrSAMLInvalidXML)
	}
	out, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		if !strings.Contains(s, "=") {
			out, err = base64.RawStdEncoding.Strict().DecodeString(s)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: invalid base64", ErrSAMLInvalidXML)
		}
	}
	if len(out) == 0 || len(out) > MaxXMLBytes {
		return nil, fmt.Errorf("%w: decoded xml exceeds size cap", ErrSAMLInvalidXML)
	}
	return out, nil
}

func InflateSAMLMessage(compressed []byte) ([]byte, error) {
	if len(compressed) == 0 {
		return nil, fmt.Errorf("%w: empty compressed payload", ErrSAMLInvalidXML)
	}
	if len(compressed) > MaxBase64Bytes {
		return nil, fmt.Errorf("%w: compressed payload exceeds size cap", ErrSAMLInvalidXML)
	}
	zr := flate.NewReader(bytes.NewReader(compressed))
	defer zr.Close()
	limited := io.LimitReader(zr, MaxInflatedBytes+1)
	out, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid deflate payload", ErrSAMLInvalidXML)
	}
	if len(out) > MaxInflatedBytes {
		return nil, fmt.Errorf("%w: inflated xml exceeds size cap", ErrSAMLInvalidXML)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty inflated payload", ErrSAMLInvalidXML)
	}
	return out, nil
}

func DecodeSAMLRequestRedirect(encoded string) ([]byte, error) {
	raw, err := DecodeSAMLResponseBase64(encoded)
	if err != nil {
		return nil, err
	}
	return InflateSAMLMessage(raw)
}

var errXMLSerialize = errors.New("saml: xml serialize failed")
