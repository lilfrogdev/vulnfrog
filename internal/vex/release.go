package vex

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	relIRISchemeRE      = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	relPURLTypeRE       = regexp.MustCompile(`^[a-z][a-z0-9.+-]*$`)
	relPURLQualKeyRE    = regexp.MustCompile(`^[a-zA-Z._-][a-zA-Z0-9._-]*$`)
	relRFC3339RE        = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$`)
	relStatuses         = map[string]struct{}{"not_affected": {}, "affected": {}, "fixed": {}, "under_investigation": {}}
	relJustifications   = map[string]struct{}{"component_not_present": {}, "vulnerable_code_not_present": {}, "vulnerable_code_not_in_execute_path": {}, "vulnerable_code_cannot_be_controlled_by_adversary": {}, "inline_mitigations_already_exist": {}}
	relSourceFields     = map[string]struct{}{"schema": {}, "author": {}, "role": {}, "document_version": {}, "statements": {}}
	relDocFields        = map[string]struct{}{"@context": {}, "@id": {}, "author": {}, "role": {}, "timestamp": {}, "last_updated": {}, "version": {}, "tooling": {}, "statements": {}}
	relStatementFields  = map[string]struct{}{"@id": {}, "vulnerability": {}, "timestamp": {}, "last_updated": {}, "products": {}, "status": {}, "version": {}, "supplier": {}, "status_notes": {}, "justification": {}, "impact_statement": {}, "action_statement": {}, "action_statement_timestamp": {}}
	relVulnFields       = map[string]struct{}{"@id": {}, "name": {}, "description": {}, "aliases": {}}
	relProductFields    = map[string]struct{}{"@id": {}, "identifiers": {}, "hashes": {}, "subcomponents": {}}
	relSubcomponentFlds = map[string]struct{}{"@id": {}, "identifiers": {}, "hashes": {}}
	relEntrypoints      = map[string]struct{}{"cmd/vulnfrog": {}, "cmd/agent": {}}
)

type ReleaseOptions struct {
	Source    string
	Version   string
	SBOMDir   string
	Timestamp string
	Output    string
	WorkDir   string
}

type ReleaseResult struct {
	Written bool
	Output  string
	Tag     string
	Version string
}

func GenerateReleaseVEX(opts ReleaseOptions) (ReleaseResult, error) {
	if opts.Version == "" {
		return ReleaseResult{}, errors.New("--version is required unless --validate-only is used")
	}
	version := opts.Version
	if strings.HasPrefix(version, "v") {
		version = version[1:]
	}
	if version == "" {
		return ReleaseResult{}, errors.New("--version must not be empty")
	}
	tag := "v" + version
	sourceAny, err := relReadJSON(opts.WorkDir, opts.Source, opts.Source)
	if err != nil {
		return ReleaseResult{}, err
	}
	if err := relValidateSource(sourceAny, opts.Source); err != nil {
		return ReleaseResult{}, err
	}
	timestamp, err := relResolveTimestamp(opts.Timestamp, opts.WorkDir)
	if err != nil {
		return ReleaseResult{}, err
	}
	source := sourceAny.(map[string]any)
	productPURLs := map[string]struct{}{}
	var productSBOMs map[string][]map[string]struct{}
	if opts.SBOMDir != "" {
		productSBOMs, err = relIndexSBOMs(opts.WorkDir, opts.SBOMDir, tag, productPURLs)
		if err != nil {
			return ReleaseResult{}, err
		}
	} else {
		for _, p := range []string{
			fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s", tag),
			fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s?type=module", tag),
			fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s#cmd/vulnfrog", tag),
			fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s#cmd/agent", tag),
			fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s?type=module#cmd/vulnfrog", tag),
			fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s?type=module#cmd/agent", tag),
		} {
			productPURLs[p] = struct{}{}
		}
	}
	matched := []any{}
	for _, stmtRaw := range source["statements"].([]any) {
		stmt := stmtRaw.(map[string]any)
		products := []any{}
		for _, productRaw := range stmt["products"].([]any) {
			product := productRaw.(map[string]any)
			pid := product["@id"].(string)
			if _, ok := productPURLs[pid]; !ok {
				continue
			}
			if subsRaw, hasSubs := product["subcomponents"]; hasSubs {
				if opts.SBOMDir == "" {
					continue
				}
				depsList, ok := productSBOMs[pid]
				if !ok {
					continue
				}
				required := map[string]struct{}{}
				for _, subRaw := range subsRaw.([]any) {
					required[subRaw.(map[string]any)["@id"].(string)] = struct{}{}
				}
				matchedDeps := false
				for _, deps := range depsList {
					if relSubset(required, deps) {
						matchedDeps = true
						break
					}
				}
				if !matchedDeps {
					continue
				}
			}
			products = append(products, productRaw)
		}
		if len(products) > 0 {
			copyStmt := make(map[string]any, len(stmt)+1)
			for k, v := range stmt {
				copyStmt[k] = v
			}
			copyStmt["products"] = products
			matched = append(matched, copyStmt)
		}
	}
	output := opts.Output
	if output == "" {
		output = fmt.Sprintf("dist/vulnfrog_%s.openvex.json", version)
	}
	if len(matched) == 0 {
		resolved := relResolvePath(opts.WorkDir, output)
		if _, err := os.Stat(resolved); err == nil {
			if err := os.Remove(resolved); err != nil {
				return ReleaseResult{}, err
			}
		}
		return ReleaseResult{Written: false, Output: output, Tag: tag, Version: version}, nil
	}
	doc := map[string]any{
		"@context":   "https://openvex.dev/ns/v0.2.0",
		"@id":        fmt.Sprintf("https://github.com/lilfrogdev/vulnfrog/releases/tag/%s/vulnfrog_%s.openvex.json", tag, version),
		"author":     source["author"],
		"timestamp":  timestamp,
		"version":    source["document_version"],
		"statements": matched,
	}
	if role, ok := source["role"]; ok {
		doc["role"] = role
	}
	if err := relValidateOpenVEX(doc, "generated document"); err != nil {
		return ReleaseResult{}, err
	}
	encoded, err := relMarshalJSON(doc)
	if err != nil {
		return ReleaseResult{}, err
	}
	resolved := relResolvePath(opts.WorkDir, output)
	parent := filepath.Dir(resolved)
	if parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return ReleaseResult{}, err
		}
	}
	if err := os.WriteFile(resolved, encoded, 0o644); err != nil {
		return ReleaseResult{}, err
	}
	written, err := relReadJSONResolved(resolved, output, output)
	if err != nil {
		return ReleaseResult{}, err
	}
	if err := relValidateOpenVEX(written, output); err != nil {
		return ReleaseResult{}, err
	}
	return ReleaseResult{Written: true, Output: output, Tag: tag, Version: version}, nil
}

func ValidateReleaseVEXFile(path, workDir string) error {
	doc, err := relReadJSON(workDir, path, "--validate-only")
	if err != nil {
		return err
	}
	return relValidateOpenVEX(doc, path)
}

func relResolvePath(workDir, path string) string {
	if workDir == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(workDir, path)
}

func relReadJSON(workDir, path, label string) (any, error) {
	return relReadJSONResolved(relResolvePath(workDir, path), label, path)
}

func relReadJSONResolved(path, label, displayPath string) (any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%s: file not found: %s", label, displayPath)
		}
		return nil, fmt.Errorf("%s: cannot read file: %v", label, err)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%s: cannot read file: invalid UTF-8", label)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return nil, fmt.Errorf("%s: invalid JSON: %v", label, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("%s: invalid JSON: extra data", label)
		}
		return nil, fmt.Errorf("%s: invalid JSON: %v", label, err)
	}
	return value, nil
}

func relMarshalJSON(value any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func relPyReprValue(value any) string {
	if value == nil {
		return "None"
	}
	switch v := value.(type) {
	case bool:
		if v {
			return "True"
		}
		return "False"
	case string:
		return relPyRepr(v)
	case json.Number:
		return v.String()
	case []any:
		parts := make([]string, len(v))
		for i, item := range v {
			parts[i] = relPyReprValue(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case map[string]any:
		return "{...}"
	default:
		return fmt.Sprint(value)
	}
}

func relPyRepr(s string) string {
	quote := byte('\'')
	if strings.ContainsRune(s, '\'') && !strings.ContainsRune(s, '"') {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case rune(quote):
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte(quote)
	return b.String()
}

func relIsNonBlankStr(value any) bool {
	s, ok := value.(string)
	return ok && strings.TrimSpace(s) != ""
}

func relHasBadPercent(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+2 >= len(s) || !relHexByte(s[i+1]) || !relHexByte(s[i+2]) {
			return true
		}
		i += 2
	}
	return false
}

func relHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func relHasForbiddenChars(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func relIsPositiveInt(value any) bool {
	n, ok := value.(json.Number)
	if !ok {
		return false
	}
	s := n.String()
	if s == "" || strings.ContainsAny(s, ".eE") || strings.HasPrefix(s, "-") {
		return false
	}
	nonzero := false
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		if s[i] != '0' {
			nonzero = true
		}
	}
	return nonzero
}

func relIsRFC3339(value any) bool {
	s, ok := value.(string)
	if !ok || !relRFC3339RE.MatchString(s) {
		return false
	}
	year := relDigits(s[0:4])
	month := relDigits(s[5:7])
	day := relDigits(s[8:10])
	hour := relDigits(s[11:13])
	minute := relDigits(s[14:16])
	second := relDigits(s[17:19])
	if year < 1 || month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59 {
		return false
	}
	days := [...]int{0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31}
	maxDay := days[month]
	if month == 2 && (year%400 == 0 || (year%4 == 0 && year%100 != 0)) {
		maxDay = 29
	}
	return day >= 1 && day <= maxDay
}

func relDigits(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		n = n*10 + int(s[i]-'0')
	}
	return n
}

func relIsIRI(value any) bool {
	s, ok := value.(string)
	if !ok || strings.TrimSpace(s) == "" || relHasForbiddenChars(s) || relHasBadPercent(s) {
		return false
	}
	if strings.ContainsAny(s, "<>\"{}|\\^`") {
		return false
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 || !relIRISchemeRE.MatchString(s[:colon]) {
		return false
	}
	scheme := strings.ToLower(s[:colon])
	rest := s[colon+1:]
	netloc := ""
	path := rest
	hasAuthority := strings.HasPrefix(rest, "//")
	if hasAuthority {
		after := rest[2:]
		idx := strings.IndexAny(after, "/?#")
		netloc = after
		path = ""
		if idx >= 0 {
			netloc = after[:idx]
			path = after[idx:]
		}
	}
	if scheme == "http" || scheme == "https" {
		if !hasAuthority {
			return false
		}
		host, ok := relParsedHost(netloc)
		return ok && host != ""
	}
	if netloc == "" && path == "" {
		return false
	}
	if scheme == "urn" {
		nid, nss, found := strings.Cut(path, ":")
		return found && nid != "" && nss != ""
	}
	return true
}

func relParsedHost(netloc string) (string, bool) {
	if idx := strings.LastIndexByte(netloc, '@'); idx >= 0 {
		netloc = netloc[idx+1:]
	}
	host := netloc
	port := ""
	hasPort := false
	if strings.HasPrefix(host, "[") {
		end := strings.IndexByte(host, ']')
		if end < 0 {
			return "", false
		}
		inner := host[1:end]
		rest := host[end+1:]
		if rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", false
			}
			port = rest[1:]
			hasPort = true
		}
		if !strings.Contains(inner, ":") || net.ParseIP(inner) == nil {
			return "", false
		}
		host = inner
	} else {
		if idx := strings.LastIndexByte(host, ':'); idx >= 0 {
			if strings.Count(host, ":") > 1 {
				return "", false
			}
			port = host[idx+1:]
			host = host[:idx]
			hasPort = true
		}
	}
	if host == "" {
		return "", false
	}
	if hasPort && port != "" {
		n := 0
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return "", false
			}
			n = n*10 + int(port[i]-'0')
			if n > 65535 {
				return "", false
			}
		}
	}
	return host, true
}

func relIsValidPURL(value any) bool {
	v, ok := value.(string)
	if !ok || strings.TrimSpace(v) == "" || relHasForbiddenChars(v) || relHasBadPercent(v) {
		return false
	}
	if strings.ContainsAny(v, "<>\"{}|\\^`") {
		return false
	}
	if !strings.HasPrefix(v, purlSchemePrefix) {
		return false
	}
	body := v[len(purlSchemePrefix):]
	if strings.Count(body, "#") > 1 {
		return false
	}
	subpath := ""
	hasSubpath := false
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		subpath = body[idx+1:]
		body = body[:idx]
		hasSubpath = true
	}
	if strings.Count(body, "?") > 1 {
		return false
	}
	qualifiers := ""
	hasQualifiers := false
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		qualifiers = body[idx+1:]
		body = body[:idx]
		hasQualifiers = true
	}
	slash := strings.IndexByte(body, '/')
	if slash < 0 {
		return false
	}
	purlType, rest := body[:slash], body[slash+1:]
	if !relPURLTypeRE.MatchString(purlType) {
		return false
	}
	path := rest
	if strings.Contains(rest, "@") {
		at := strings.LastIndexByte(rest, '@')
		path = rest[:at]
		if rest[at+1:] == "" {
			return false
		}
	}
	if path == "" {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || segment == "." || segment == ".." {
			return false
		}
	}
	if hasQualifiers {
		if qualifiers == "" {
			return false
		}
		seen := map[string]struct{}{}
		for _, part := range strings.Split(qualifiers, "&") {
			eq := strings.IndexByte(part, '=')
			if eq < 0 {
				return false
			}
			key, val := part[:eq], part[eq+1:]
			if key == "" || val == "" || !relPURLQualKeyRE.MatchString(key) {
				return false
			}
			lowered := strings.ToLower(key)
			if _, dup := seen[lowered]; dup {
				return false
			}
			seen[lowered] = struct{}{}
		}
	}
	if hasSubpath {
		if subpath == "" {
			return false
		}
		for _, segment := range strings.Split(subpath, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return false
			}
		}
	}
	return true
}

type releasePURLParts struct {
	purlType   string
	path       string
	version    string
	qualifiers string
	subpath    string
}

func relParsePURLParts(v string) releasePURLParts {
	body := v[len(purlSchemePrefix):]
	parts := releasePURLParts{}
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		parts.subpath = body[idx+1:]
		body = body[:idx]
	}
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		parts.qualifiers = body[idx+1:]
		body = body[:idx]
	}
	slash := strings.IndexByte(body, '/')
	parts.purlType = body[:slash]
	rest := body[slash+1:]
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		parts.path = rest[:at]
		parts.version = rest[at+1:]
	} else {
		parts.path = rest
	}
	return parts
}

func relPURLQualifiersMap(v string) map[string]string {
	out := map[string]string{}
	parts := relParsePURLParts(v)
	if parts.qualifiers == "" {
		return out
	}
	for _, pair := range strings.Split(parts.qualifiers, "&") {
		k, val, _ := strings.Cut(pair, "=")
		out[strings.ToLower(k)] = val
	}
	return out
}

func relPURLsCompatible(a, b string) bool {
	pa, pb := relParsePURLParts(a), relParsePURLParts(b)
	if pa.purlType != pb.purlType || pa.path != pb.path || pa.version != pb.version || pa.subpath != pb.subpath {
		return false
	}
	qa, qb := relPURLQualifiersMap(a), relPURLQualifiersMap(b)
	for k, va := range qa {
		if vb, ok := qb[k]; ok && va != vb {
			return false
		}
	}
	return true
}

func relCheckFields(obj map[string]any, allowed map[string]struct{}, where, what string) error {
	var unknown []string
	for key := range obj {
		if _, ok := allowed[key]; !ok {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	sort.Strings(unknown)
	parts := make([]string, len(unknown))
	for i, key := range unknown {
		parts[i] = relPyRepr(key)
	}
	return fmt.Errorf("%s: unknown field(s) in %s: [%s]", where, what, strings.Join(parts, ", "))
}

func relValidateStringMap(value any, where, field string) error {
	obj, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: %s must be an object", where, field)
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if strings.TrimSpace(key) == "" || !relIsNonBlankStr(obj[key]) {
			return fmt.Errorf("%s: %s keys and values must be non-blank strings", where, field)
		}
	}
	return nil
}

func relValidateVulnerability(value any, where string) error {
	vuln, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: vulnerability must be an object", where)
	}
	if err := relCheckFields(vuln, relVulnFields, where, "vulnerability"); err != nil {
		return err
	}
	if !relIsNonBlankStr(vuln["name"]) {
		return fmt.Errorf("%s: vulnerability.name must be a non-blank string", where)
	}
	if id, ok := vuln["@id"]; ok && !relIsIRI(id) {
		return fmt.Errorf("%s: vulnerability.@id must be a valid IRI", where)
	}
	if desc, ok := vuln["description"]; ok && !relIsNonBlankStr(desc) {
		return fmt.Errorf("%s: vulnerability.description must be a non-blank string", where)
	}
	if aliasesAny, ok := vuln["aliases"]; ok {
		aliases, ok := aliasesAny.([]any)
		if !ok {
			return fmt.Errorf("%s: vulnerability.aliases must be a list of strings", where)
		}
		seen := map[string]struct{}{}
		for _, aliasAny := range aliases {
			alias, ok := aliasAny.(string)
			if !ok || strings.TrimSpace(alias) == "" {
				return fmt.Errorf("%s: vulnerability.aliases entries must be non-blank strings", where)
			}
			if _, dup := seen[alias]; dup {
				return fmt.Errorf("%s: vulnerability.aliases contains duplicate %s", where, relPyRepr(alias))
			}
			seen[alias] = struct{}{}
		}
	}
	return nil
}

func relValidateProducts(value any, where string) error {
	products, ok := value.([]any)
	if !ok || len(products) == 0 {
		return fmt.Errorf("%s: products must be a non-empty list", where)
	}
	seenProductIDs := map[string]struct{}{}
	for i, productAny := range products {
		pwhere := fmt.Sprintf("%s: products[%d]", where, i)
		product, ok := productAny.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be an object", pwhere)
		}
		if err := relCheckFields(product, relProductFields, pwhere, "product"); err != nil {
			return err
		}
		pidAny := product["@id"]
		if !relIsValidPURL(pidAny) {
			return fmt.Errorf("%s.@id must be a valid pkg: PURL", pwhere)
		}
		pid := pidAny.(string)
		if _, dup := seenProductIDs[pid]; dup {
			return fmt.Errorf("%s: duplicate product @id %s", where, relPyRepr(pid))
		}
		seenProductIDs[pid] = struct{}{}
		for _, field := range []string{"identifiers", "hashes"} {
			if val, ok := product[field]; ok {
				if err := relValidateStringMap(val, pwhere, field); err != nil {
					return err
				}
			}
		}
		if identifiersAny, ok := product["identifiers"]; ok {
			identifiers := identifiersAny.(map[string]any)
			if purlAny, ok := identifiers["purl"]; ok {
				if !relIsValidPURL(purlAny) {
					return fmt.Errorf("%s.identifiers.purl must be a valid pkg: PURL", pwhere)
				}
				if purlAny.(string) != pid {
					return fmt.Errorf("%s.identifiers.purl must match %s.@id", pwhere, pwhere)
				}
			}
		}
		if subsAny, ok := product["subcomponents"]; ok {
			subs, ok := subsAny.([]any)
			if !ok || len(subs) == 0 {
				return fmt.Errorf("%s.subcomponents must be a non-empty list", pwhere)
			}
			seenSubIDs := map[string]struct{}{}
			for j, subAny := range subs {
				swhere := fmt.Sprintf("%s.subcomponents[%d]", pwhere, j)
				sub, ok := subAny.(map[string]any)
				if !ok {
					return fmt.Errorf("%s must be an object", swhere)
				}
				if err := relCheckFields(sub, relSubcomponentFlds, swhere, "subcomponent"); err != nil {
					return err
				}
				sidAny := sub["@id"]
				if !relIsValidPURL(sidAny) {
					return fmt.Errorf("%s.@id must be a valid pkg: PURL", swhere)
				}
				sid := sidAny.(string)
				if _, dup := seenSubIDs[sid]; dup {
					return fmt.Errorf("%s: duplicate subcomponent @id %s", pwhere, relPyRepr(sid))
				}
				seenSubIDs[sid] = struct{}{}
				for _, field := range []string{"identifiers", "hashes"} {
					if val, ok := sub[field]; ok {
						if err := relValidateStringMap(val, swhere, field); err != nil {
							return err
						}
					}
				}
				if identifiersAny, ok := sub["identifiers"]; ok {
					identifiers := identifiersAny.(map[string]any)
					if purlAny, ok := identifiers["purl"]; ok {
						if !relIsValidPURL(purlAny) {
							return fmt.Errorf("%s.identifiers.purl must be a valid pkg: PURL", swhere)
						}
						if purlAny.(string) != sid {
							return fmt.Errorf("%s.identifiers.purl must match %s.@id", swhere, swhere)
						}
					}
				}
			}
		}
	}
	return nil
}

func relValidateStatement(value any, where string) error {
	stmt, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: statement must be an object", where)
	}
	if err := relCheckFields(stmt, relStatementFields, where, "statement"); err != nil {
		return err
	}
	if err := relValidateVulnerability(stmt["vulnerability"], where); err != nil {
		return err
	}
	if id, ok := stmt["@id"]; ok && !relIsIRI(id) {
		return fmt.Errorf("%s: @id must be a valid IRI", where)
	}
	if version, ok := stmt["version"]; ok && !relIsPositiveInt(version) {
		return fmt.Errorf("%s: version must be a positive integer", where)
	}
	for _, key := range []string{"timestamp", "last_updated", "action_statement_timestamp"} {
		if val, ok := stmt[key]; ok && !relIsRFC3339(val) {
			return fmt.Errorf("%s: %s must be a valid RFC3339 timestamp", where, key)
		}
	}
	if err := relValidateProducts(stmt["products"], where); err != nil {
		return err
	}
	status, ok := stmt["status"].(string)
	if !ok {
		return fmt.Errorf("%s: status must be one of ['affected', 'fixed', 'not_affected', 'under_investigation']", where)
	}
	if _, ok := relStatuses[status]; !ok {
		return fmt.Errorf("%s: status must be one of ['affected', 'fixed', 'not_affected', 'under_investigation']", where)
	}
	for _, key := range []string{"supplier", "status_notes"} {
		if val, ok := stmt[key]; ok && !relIsNonBlankStr(val) {
			return fmt.Errorf("%s: %s must be a non-blank string", where, key)
		}
	}
	if val, ok := stmt["impact_statement"]; ok && !relIsNonBlankStr(val) {
		return fmt.Errorf("%s: impact_statement must be a non-blank string", where)
	}
	if val, ok := stmt["action_statement"]; ok && !relIsNonBlankStr(val) {
		return fmt.Errorf("%s: action_statement must be a non-blank string", where)
	}
	if justificationAny, ok := stmt["justification"]; ok {
		justification, ok := justificationAny.(string)
		if !ok {
			return fmt.Errorf("%s: invalid justification %s", where, relPyReprValue(justificationAny))
		}
		if _, ok := relJustifications[justification]; !ok {
			return fmt.Errorf("%s: invalid justification %s", where, relPyRepr(justification))
		}
	}
	switch status {
	case "not_affected":
		_, hasJustification := stmt["justification"]
		_, hasImpact := stmt["impact_statement"]
		if !hasJustification && !hasImpact {
			return fmt.Errorf("%s: not_affected requires justification or impact_statement", where)
		}
		_, hasAction := stmt["action_statement"]
		_, hasActionTS := stmt["action_statement_timestamp"]
		if hasAction || hasActionTS {
			return fmt.Errorf("%s: not_affected forbids action_statement and action_statement_timestamp", where)
		}
	case "affected":
		if !relIsNonBlankStr(stmt["action_statement"]) {
			return fmt.Errorf("%s: affected requires non-blank action_statement", where)
		}
		_, hasJustification := stmt["justification"]
		_, hasImpact := stmt["impact_statement"]
		if hasJustification || hasImpact {
			return fmt.Errorf("%s: affected forbids justification and impact_statement", where)
		}
	default:
		for _, key := range []string{"justification", "impact_statement", "action_statement", "action_statement_timestamp"} {
			if _, ok := stmt[key]; ok {
				return fmt.Errorf("%s: %s forbids %s", where, status, key)
			}
		}
	}
	return nil
}

func relValidateUniqueStatements(value any, label string) error {
	statements, ok := value.([]any)
	if !ok {
		return fmt.Errorf("%s: statements must be a list", label)
	}
	seenPairs := map[[2]string]struct{}{}
	seenCanonical := map[string]struct{}{}
	seenStmtIDs := map[string]struct{}{}
	for i, stmtAny := range statements {
		where := fmt.Sprintf("%s: statements[%d]", label, i)
		if err := relValidateStatement(stmtAny, where); err != nil {
			return err
		}
		stmt := stmtAny.(map[string]any)
		if idAny, ok := stmt["@id"]; ok {
			id := idAny.(string)
			if _, dup := seenStmtIDs[id]; dup {
				return fmt.Errorf("%s duplicate statement @id %s", where, relPyRepr(id))
			}
			seenStmtIDs[id] = struct{}{}
		}
		canonicalBytes, err := json.Marshal(stmt)
		if err != nil {
			return fmt.Errorf("%s: invalid statement JSON", where)
		}
		canonical := string(canonicalBytes)
		if _, dup := seenCanonical[canonical]; dup {
			return fmt.Errorf("%s duplicates an earlier statement", where)
		}
		seenCanonical[canonical] = struct{}{}
		vulnName := stmt["vulnerability"].(map[string]any)["name"].(string)
		for _, productAny := range stmt["products"].([]any) {
			product := productAny.(map[string]any)
			pair := [2]string{vulnName, product["@id"].(string)}
			if _, dup := seenPairs[pair]; dup {
				return fmt.Errorf("%s duplicates vulnerability/product pair (%s, %s)", where, relPyRepr(pair[0]), relPyRepr(pair[1]))
			}
			seenPairs[pair] = struct{}{}
		}
	}
	return nil
}

func relValidateOpenVEX(value any, label string) error {
	doc, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: document must be a JSON object", label)
	}
	if err := relCheckFields(doc, relDocFields, label, "document"); err != nil {
		return err
	}
	if ctx, ok := doc["@context"].(string); !ok || ctx != "https://openvex.dev/ns/v0.2.0" {
		return fmt.Errorf("%s: @context must be https://openvex.dev/ns/v0.2.0", label)
	}
	if !relIsIRI(doc["@id"]) {
		return fmt.Errorf("%s: @id must be a valid IRI", label)
	}
	if !relIsNonBlankStr(doc["author"]) {
		return fmt.Errorf("%s: author must be a non-blank string", label)
	}
	for _, key := range []string{"role", "tooling"} {
		if val, ok := doc[key]; ok && !relIsNonBlankStr(val) {
			return fmt.Errorf("%s: %s must be a non-blank string", label, key)
		}
	}
	if !relIsRFC3339(doc["timestamp"]) {
		return fmt.Errorf("%s: timestamp must be a valid RFC3339 timestamp", label)
	}
	if val, ok := doc["last_updated"]; ok && !relIsRFC3339(val) {
		return fmt.Errorf("%s: last_updated must be a valid RFC3339 timestamp", label)
	}
	if !relIsPositiveInt(doc["version"]) {
		return fmt.Errorf("%s: version must be a positive integer", label)
	}
	statements, ok := doc["statements"].([]any)
	if !ok || len(statements) == 0 {
		return fmt.Errorf("%s: statements must be a non-empty list", label)
	}
	return relValidateUniqueStatements(statements, label)
}

func relValidateSource(value any, label string) error {
	doc, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: source must be a JSON object", label)
	}
	if err := relCheckFields(doc, relSourceFields, label, "source"); err != nil {
		return err
	}
	if schema, ok := doc["schema"].(string); !ok || schema != "vulnfrog-vex-source/v1" {
		return fmt.Errorf("%s: schema must be vulnfrog-vex-source/v1", label)
	}
	if !relIsNonBlankStr(doc["author"]) {
		return fmt.Errorf("%s: author must be a non-blank string", label)
	}
	if val, ok := doc["role"]; ok && !relIsNonBlankStr(val) {
		return fmt.Errorf("%s: role must be a non-blank string", label)
	}
	if !relIsPositiveInt(doc["document_version"]) {
		return fmt.Errorf("%s: document_version must be a positive integer", label)
	}
	statements, ok := doc["statements"]
	if !ok {
		return fmt.Errorf("%s: statements must be a list", label)
	}
	if _, ok := statements.([]any); !ok {
		return fmt.Errorf("%s: statements must be a list", label)
	}
	return relValidateUniqueStatements(statements, label)
}

func relResolveTimestamp(explicit, workDir string) (string, error) {
	if explicit != "" {
		if !relIsRFC3339(explicit) {
			return "", fmt.Errorf("--timestamp must be a valid RFC3339 timestamp: %s", relPyRepr(explicit))
		}
		return explicit, nil
	}
	if buildDate := strings.TrimSpace(os.Getenv("BUILD_DATE")); buildDate != "" {
		if !relIsRFC3339(buildDate) {
			return "", fmt.Errorf("BUILD_DATE must be a valid RFC3339 timestamp: %s", relPyRepr(buildDate))
		}
		return buildDate, nil
	}
	epoch := strings.TrimSpace(os.Getenv("SOURCE_DATE_EPOCH"))
	if epoch == "" {
		epoch = relGitHeadEpoch(workDir)
	}
	if epoch != "" {
		parsed, ok := relParsePyInt(epoch)
		if !ok {
			return "", fmt.Errorf("invalid SOURCE_DATE_EPOCH: %s", relPyRepr(epoch))
		}
		return timeFromUnix(parsed), nil
	}
	return "1970-01-01T00:00:00Z", nil
}

func relGitHeadEpoch(workDir string) string {
	cmd := exec.Command("git", "show", "-s", "--format=%ct", "HEAD")
	if workDir != "" {
		cmd.Dir = workDir
	}
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func relParsePyInt(s string) (int64, bool) {
	if s == "" {
		return 0, false
	}
	i := 0
	sign := int64(1)
	switch s[0] {
	case '+':
		i = 1
	case '-':
		sign = -1
		i = 1
	}
	if i >= len(s) {
		return 0, false
	}
	var val int64
	for ; i < len(s); i++ {
		c := s[i]
		if c == '_' {
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
		d := int64(c - '0')
		if val > (1<<63-1-d)/10 {
			return 0, false
		}
		val = val*10 + d
	}
	return sign * val, true
}

func timeFromUnix(sec int64) string {
	return time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05Z")
}

func relSubset(required, deps map[string]struct{}) bool {
	for id := range required {
		if _, ok := deps[id]; !ok {
			return false
		}
	}
	return true
}

func relIndexSBOMs(workDir, sbomDir, tag string, productPURLs map[string]struct{}) (map[string][]map[string]struct{}, error) {
	rootBase := fmt.Sprintf("pkg:golang/github.com/lilfrogdev/vulnfrog@%s", tag)
	rootModule := rootBase
	rootModuleTyped := rootBase + "?type=module"
	resolvedDir := relResolvePath(workDir, sbomDir)
	pattern := filepath.Join(resolvedDir, "*.cdx.json")
	paths, err := filepath.Glob(pattern)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no *.cdx.json files found in --sbom-dir: %s", sbomDir)
	}
	sort.Strings(paths)
	productSBOMs := map[string][]map[string]struct{}{}
	record := func(pid string, deps map[string]struct{}) {
		productSBOMs[pid] = append(productSBOMs[pid], deps)
	}
	for _, path := range paths {
		label := filepath.Join(sbomDir, filepath.Base(path))
		sbomAny, err := relReadJSONResolved(path, label, label)
		if err != nil {
			return nil, err
		}
		sbom, ok := sbomAny.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: SBOM must be a JSON object", label)
		}
		if val, ok := sbom["bomFormat"].(string); !ok || val != "CycloneDX" {
			return nil, fmt.Errorf("%s: bomFormat must be CycloneDX", label)
		}
		if val, ok := sbom["specVersion"].(string); !ok || val != "1.6" {
			return nil, fmt.Errorf("%s: specVersion must be 1.6", label)
		}
		metadata, ok := sbom["metadata"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: metadata must be an object", label)
		}
		comp, ok := metadata["component"].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: metadata.component must be an object", label)
		}
		if val, ok := comp["name"].(string); !ok || val != "github.com/lilfrogdev/vulnfrog" {
			return nil, fmt.Errorf("%s: metadata.component.name must be github.com/lilfrogdev/vulnfrog", label)
		}
		if val, ok := comp["version"].(string); !ok || val != tag {
			return nil, fmt.Errorf("%s: metadata.component.version must be %s", label, tag)
		}
		var rootPurls []string
		var entrypoints []string
		for _, key := range []string{"purl", "bom-ref"} {
			val, exists := comp[key]
			if !exists {
				return nil, fmt.Errorf("%s: metadata.component must define %s", label, key)
			}
			if !relIsValidPURL(val) {
				return nil, fmt.Errorf("%s: component.%s must be a valid pkg: PURL", label, key)
			}
			valStr := val.(string)
			parts := relParsePURLParts(valStr)
			if parts.purlType != "golang" || parts.path != "github.com/lilfrogdev/vulnfrog" || parts.version != tag {
				return nil, fmt.Errorf("%s: component.%s must reference pkg:golang/github.com/lilfrogdev/vulnfrog@%s", label, key, tag)
			}
			if _, ok := relEntrypoints[parts.subpath]; !ok {
				return nil, fmt.Errorf("%s: component.%s must have entrypoint subpath in ['cmd/agent', 'cmd/vulnfrog']", label, key)
			}
			entrypoints = append(entrypoints, parts.subpath)
			rootPurls = append(rootPurls, valStr)
		}
		if entrypoints[0] != entrypoints[1] {
			return nil, fmt.Errorf("%s: component purl and bom-ref entrypoints must match", label)
		}
		entrypoint := entrypoints[0]
		components, ok := sbom["components"].([]any)
		if !ok || len(components) == 0 {
			return nil, fmt.Errorf("%s: components must be a non-empty list", label)
		}
		sbomDeps := map[string]struct{}{}
		for i, compAny := range components {
			component, ok := compAny.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s: components[%d] must be an object", label, i)
			}
			purlVal, hasPURL := component["purl"]
			bomRefVal, hasBomRef := component["bom-ref"]
			if !hasPURL && !hasBomRef {
				return nil, fmt.Errorf("%s: components[%d] must define purl or bom-ref", label, i)
			}
			depPURL := ""
			if hasPURL {
				if !relIsValidPURL(purlVal) {
					return nil, fmt.Errorf("%s: components[%d].purl must be a valid pkg: PURL", label, i)
				}
				depPURL = purlVal.(string)
			}
			bomRef := ""
			hasValidBomRef := false
			if hasBomRef {
				if !relIsNonBlankStr(bomRefVal) {
					return nil, fmt.Errorf("%s: components[%d].bom-ref must be a non-blank string", label, i)
				}
				bomRefStr := bomRefVal.(string)
				if strings.HasPrefix(bomRefStr, purlSchemePrefix) {
					if !relIsValidPURL(bomRefStr) {
						return nil, fmt.Errorf("%s: components[%d].bom-ref must be a valid pkg: PURL", label, i)
					}
					if hasPURL && !relPURLsCompatible(bomRefStr, depPURL) {
						return nil, fmt.Errorf("%s: components[%d] purl and bom-ref identity or qualifiers mismatch", label, i)
					}
					bomRef = bomRefStr
					hasValidBomRef = true
				}
			}
			if !hasPURL && !hasValidBomRef {
				return nil, fmt.Errorf("%s: components[%d] must define a valid pkg: PURL in purl or bom-ref", label, i)
			}
			if hasPURL {
				sbomDeps[depPURL] = struct{}{}
			}
			if hasValidBomRef {
				sbomDeps[bomRef] = struct{}{}
			}
		}
		for _, rootPurl := range rootPurls {
			productPURLs[rootPurl] = struct{}{}
			record(rootPurl, sbomDeps)
		}
		for _, alias := range []string{
			rootModule,
			rootModuleTyped,
			rootBase + "#" + entrypoint,
			rootBase + "?type=module#" + entrypoint,
		} {
			productPURLs[alias] = struct{}{}
			record(alias, sbomDeps)
		}
	}
	return productSBOMs, nil
}
