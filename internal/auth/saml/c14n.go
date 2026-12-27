package saml

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

const (
	MaxC14NBytes         = 1 << 20
	MaxInclusivePrefixes = 64
)

var errC14NBudget = fmt.Errorf("%w: canonical output exceeds size cap", ErrSAMLInvalidXML)

type markupWriter interface {
	WriteByte(byte) error
	WriteString(string) (int, error)
}

type cappedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (c *cappedBuffer) WriteString(s string) (int, error) {
	if c.buf.Len()+len(s) > c.limit {
		return 0, errC14NBudget
	}
	return c.buf.WriteString(s)
}

func (c *cappedBuffer) WriteByte(b byte) error {
	if c.buf.Len() >= c.limit {
		return errC14NBudget
	}
	return c.buf.WriteByte(b)
}

func (c *cappedBuffer) Bytes() []byte {
	return c.buf.Bytes()
}

func CanonicalizeNode(node *xmlNode, inclusivePrefixList string, exclude *xmlNode) ([]byte, error) {
	if node == nil || node.kind != xmlElementNode {
		return nil, fmt.Errorf("%w: canonicalization requires element", ErrSAMLInvalidXML)
	}
	inclusive, err := parseInclusivePrefixList(inclusivePrefixList)
	if err != nil {
		return nil, err
	}
	buf := &cappedBuffer{limit: MaxC14NBytes}
	rendered := make(map[string]string)
	if err := writeCanonicalElement(buf, node, inclusive, exclude, rendered); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func parseInclusivePrefixList(prefixList string) ([]string, error) {
	tokens := strings.Fields(prefixList)
	if len(tokens) > MaxInclusivePrefixes {
		return nil, fmt.Errorf("%w: too many inclusive prefixes", ErrSAMLInvalidXML)
	}
	seen := make(map[string]bool)
	var out []string
	for _, token := range tokens {
		var pfx string
		if token == "#default" {
			pfx = ""
		} else {
			if strings.HasPrefix(token, "#") || !isValidNCName(token) {
				return nil, fmt.Errorf("%w: invalid inclusive prefix", ErrSAMLInvalidXML)
			}
			pfx = token
		}
		if !seen[pfx] {
			if len(out) >= MaxInclusivePrefixes {
				return nil, fmt.Errorf("%w: too many inclusive prefixes", ErrSAMLInvalidXML)
			}
			seen[pfx] = true
			out = append(out, pfx)
		}
	}
	return out, nil
}

func writeCanonicalElement(w markupWriter, node *xmlNode, inclusive []string, exclude *xmlNode, rendered map[string]string) error {
	current := make(map[string]string, len(rendered)+4)
	for k, v := range rendered {
		current[k] = v
	}
	needed := make(map[string]bool)
	if node.prefix == "" {
		needed[""] = true
	} else if node.prefix != "xml" {
		needed[node.prefix] = true
	}
	for _, a := range node.attrs {
		if a.Prefix != "" && a.Prefix != "xml" {
			needed[a.Prefix] = true
		}
	}
	for _, pfx := range inclusive {
		if pfx != "xml" {
			needed[pfx] = true
		}
	}
	emittedNS := make(map[string]string)
	for pfx := range needed {
		if pfx == "xml" {
			continue
		}
		uri := lookupNS(node, pfx)
		if pfx == "" {
			if uri == "" {
				if current[""] != "" {
					emittedNS[""] = ""
					current[""] = ""
				}
				continue
			}
			if current[""] != uri {
				emittedNS[""] = uri
				current[""] = uri
			}
			continue
		}
		if uri == "" {
			continue
		}
		if current[pfx] != uri {
			emittedNS[pfx] = uri
			current[pfx] = uri
		}
	}
	writeString := func(s string) error {
		_, err := w.WriteString(s)
		return err
	}
	if err := w.WriteByte('<'); err != nil {
		return err
	}
	if err := writeString(node.qname); err != nil {
		return err
	}
	if uri, ok := emittedNS[""]; ok {
		if err := writeString(` xmlns="`); err != nil {
			return err
		}
		if err := writeCanonicalAttrValue(w, uri); err != nil {
			return err
		}
		if err := w.WriteByte('"'); err != nil {
			return err
		}
	}
	var prefixes []string
	for pfx := range emittedNS {
		if pfx != "" {
			prefixes = append(prefixes, pfx)
		}
	}
	sort.Strings(prefixes)
	for _, pfx := range prefixes {
		if err := writeString(` xmlns:`); err != nil {
			return err
		}
		if err := writeString(pfx); err != nil {
			return err
		}
		if err := writeString(`="`); err != nil {
			return err
		}
		if err := writeCanonicalAttrValue(w, emittedNS[pfx]); err != nil {
			return err
		}
		if err := w.WriteByte('"'); err != nil {
			return err
		}
	}
	attrs := make([]xmlAttr, len(node.attrs))
	copy(attrs, node.attrs)
	sort.SliceStable(attrs, func(i, j int) bool {
		if attrs[i].NS != attrs[j].NS {
			return attrs[i].NS < attrs[j].NS
		}
		return attrs[i].Local < attrs[j].Local
	})
	for _, a := range attrs {
		if err := w.WriteByte(' '); err != nil {
			return err
		}
		if err := writeString(a.QName); err != nil {
			return err
		}
		if err := writeString(`="`); err != nil {
			return err
		}
		if err := writeCanonicalAttrValue(w, a.Value); err != nil {
			return err
		}
		if err := w.WriteByte('"'); err != nil {
			return err
		}
	}
	if err := w.WriteByte('>'); err != nil {
		return err
	}
	for _, c := range node.children {
		if c == exclude {
			continue
		}
		switch c.kind {
		case xmlTextNode:
			if err := writeCanonicalText(w, c.text); err != nil {
				return err
			}
		case xmlElementNode:
			if err := writeCanonicalElement(w, c, inclusive, exclude, current); err != nil {
				return err
			}
		}
	}
	if err := writeString("</"); err != nil {
		return err
	}
	if err := writeString(node.qname); err != nil {
		return err
	}
	return w.WriteByte('>')
}

func writeCanonicalText(w markupWriter, s string) error {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			if _, err := w.WriteString("&amp;"); err != nil {
				return err
			}
		case '<':
			if _, err := w.WriteString("&lt;"); err != nil {
				return err
			}
		case '>':
			if _, err := w.WriteString("&gt;"); err != nil {
				return err
			}
		case '\r':
			if _, err := w.WriteString("&#xD;"); err != nil {
				return err
			}
		default:
			if err := w.WriteByte(s[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeCanonicalAttrValue(w markupWriter, s string) error {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '&':
			if _, err := w.WriteString("&amp;"); err != nil {
				return err
			}
		case '<':
			if _, err := w.WriteString("&lt;"); err != nil {
				return err
			}
		case '"':
			if _, err := w.WriteString("&quot;"); err != nil {
				return err
			}
		case '\t':
			if _, err := w.WriteString("&#x9;"); err != nil {
				return err
			}
		case '\n':
			if _, err := w.WriteString("&#xA;"); err != nil {
				return err
			}
		case '\r':
			if _, err := w.WriteString("&#xD;"); err != nil {
				return err
			}
		default:
			if err := w.WriteByte(s[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func serializeXML(node *xmlNode) ([]byte, error) {
	if node == nil || node.kind != xmlElementNode {
		return nil, errXMLSerialize
	}
	var buf bytes.Buffer
	if _, err := buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>`); err != nil {
		return nil, err
	}
	if err := writeSerializedElement(&buf, node); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeSerializedElement(buf *bytes.Buffer, node *xmlNode) error {
	if node == nil || node.kind != xmlElementNode {
		return errXMLSerialize
	}
	if err := buf.WriteByte('<'); err != nil {
		return err
	}
	if _, err := buf.WriteString(node.qname); err != nil {
		return err
	}
	if node.nsDecls != nil {
		if uri, ok := node.nsDecls[""]; ok {
			if _, err := buf.WriteString(` xmlns="`); err != nil {
				return err
			}
			if err := writeCanonicalAttrValue(buf, uri); err != nil {
				return err
			}
			if err := buf.WriteByte('"'); err != nil {
				return err
			}
		}
		var prefixes []string
		for pfx := range node.nsDecls {
			if pfx != "" && pfx != "xml" {
				prefixes = append(prefixes, pfx)
			}
		}
		sort.Strings(prefixes)
		for _, pfx := range prefixes {
			if _, err := buf.WriteString(` xmlns:`); err != nil {
				return err
			}
			if _, err := buf.WriteString(pfx); err != nil {
				return err
			}
			if _, err := buf.WriteString(`="`); err != nil {
				return err
			}
			if err := writeCanonicalAttrValue(buf, node.nsDecls[pfx]); err != nil {
				return err
			}
			if err := buf.WriteByte('"'); err != nil {
				return err
			}
		}
	}
	for _, a := range node.attrs {
		if err := buf.WriteByte(' '); err != nil {
			return err
		}
		if _, err := buf.WriteString(a.QName); err != nil {
			return err
		}
		if _, err := buf.WriteString(`="`); err != nil {
			return err
		}
		if err := writeCanonicalAttrValue(buf, a.Value); err != nil {
			return err
		}
		if err := buf.WriteByte('"'); err != nil {
			return err
		}
	}
	if err := buf.WriteByte('>'); err != nil {
		return err
	}
	for _, c := range node.children {
		switch c.kind {
		case xmlTextNode:
			if err := writeCanonicalText(buf, c.text); err != nil {
				return err
			}
		case xmlElementNode:
			if err := writeSerializedElement(buf, c); err != nil {
				return err
			}
		}
	}
	if _, err := buf.WriteString("</"); err != nil {
		return err
	}
	if _, err := buf.WriteString(node.qname); err != nil {
		return err
	}
	return buf.WriteByte('>')
}
