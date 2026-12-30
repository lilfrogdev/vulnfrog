package vex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	OpenVEXContext        = "https://openvex.dev/ns/v0.2.0"
	MaxOpenVEXBytes       = 2 << 20
	MaxOpenVEXStatements  = 10000
	openVEXMaxJSONDepth   = 256
	openVEXProofPageLimit = 500
)

type Document struct {
	Context     string      `json:"@context"`
	ID          string      `json:"@id"`
	Author      string      `json:"author"`
	Role        string      `json:"role,omitempty"`
	Timestamp   string      `json:"timestamp"`
	LastUpdated string      `json:"last_updated,omitempty"`
	Version     int         `json:"version"`
	Tooling     string      `json:"tooling,omitempty"`
	Statements  []Statement `json:"statements"`
}

type Statement struct {
	ID                       string        `json:"@id,omitempty"`
	Vulnerability            Vulnerability `json:"vulnerability"`
	Timestamp                string        `json:"timestamp,omitempty"`
	LastUpdated              string        `json:"last_updated,omitempty"`
	Products                 []Product     `json:"products"`
	Status                   string        `json:"status"`
	Version                  int           `json:"version,omitempty"`
	Supplier                 string        `json:"supplier,omitempty"`
	StatusNotes              string        `json:"status_notes,omitempty"`
	Justification            string        `json:"justification,omitempty"`
	ImpactStatement          string        `json:"impact_statement,omitempty"`
	ActionStatement          string        `json:"action_statement,omitempty"`
	ActionStatementTimestamp string        `json:"action_statement_timestamp,omitempty"`
}

type Vulnerability struct {
	ID          string   `json:"@id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Aliases     []string `json:"aliases,omitempty"`
}

type Product struct {
	ID            string            `json:"@id"`
	Identifiers   map[string]string `json:"identifiers,omitempty"`
	Hashes        map[string]string `json:"hashes,omitempty"`
	Subcomponents []Subcomponent    `json:"subcomponents,omitempty"`
}

type Subcomponent struct {
	ID          string            `json:"@id"`
	Identifiers map[string]string `json:"identifiers,omitempty"`
	Hashes      map[string]string `json:"hashes,omitempty"`
}

type GenerateOptions struct {
	Context         context.Context
	Ctx             context.Context
	Store           store.Store
	WorkspaceID     string
	BaseURL         string
	Author          string
	Role            string
	Tooling         string
	Version         int
	Now             time.Time
	Timestamp       time.Time
	Policy          *models.Policy
	Findings        []models.Finding
	RiskAcceptances []models.RiskAcceptance
	Acceptances     []models.RiskAcceptance
	Proofs          []models.CaseProof
	VerifiedProofs  []models.CaseProof
	Coverages       []models.RiskAcceptanceCoverage
}

type ImportOptions struct {
	WorkspaceID      string
	Owner            string
	ApproverID       string
	ApproverEmail    string
	ExpiresAt        time.Time
	Policy           *models.Policy
	Now              time.Time
	Data             any
	RawJSON          []byte
	Raw              []byte
	Payload          []byte
	Body             []byte
	Document         any
	Findings         []models.Finding
	FindingsProvided bool
	Actor            string
	ActorID          string
	Audit            *store.GovernanceAuditAppendParams
}

type ImportResult struct {
	Document           *Document                          `json:"document,omitempty"`
	DocumentID         string                             `json:"document_id,omitempty"`
	Acceptances        []models.RiskAcceptance            `json:"acceptances"`
	RiskAcceptances    []models.RiskAcceptance            `json:"-"`
	Coverages          []models.RiskAcceptanceCoverage    `json:"coverages"`
	AffectedHosts      []string                           `json:"affected_hosts,omitempty"`
	AuditResult        *store.GovernanceAuditAppendResult `json:"-"`
	Count              int                                `json:"count"`
	Imported           int                                `json:"imported"`
	Created            int                                `json:"created"`
	AcceptancesCreated int                                `json:"acceptances_created"`
}

func LoadAllVerifiedProofs(ctx context.Context, st store.Store, workspaceID string) ([]models.CaseProof, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if st == nil {
		return nil, errors.New("vex: store is required")
	}
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return nil, errors.New("vex: workspace_id is required")
	}
	out := make([]models.CaseProof, 0)
	seenCursors := make(map[string]struct{})
	var afterMs int64
	var afterID string
	for pages := 0; ; pages++ {
		if pages > 100000 {
			return nil, errors.New("vex: proof pagination did not terminate")
		}
		page, err := st.ListWorkspaceVerifiedProofsPage(ctx, workspaceID, afterMs, afterID, openVEXProofPageLimit)
		if err != nil {
			return nil, err
		}
		if len(page) == 0 {
			return out, nil
		}
		out = append(out, page...)
		last := page[len(page)-1]
		if last.VerifiedMs != 0 || last.ID != "" {
			cursor := fmt.Sprintf("%d\x00%s", last.VerifiedMs, last.ID)
			if _, ok := seenCursors[cursor]; ok {
				return nil, errors.New("vex: proof pagination cursor did not advance")
			}
			seenCursors[cursor] = struct{}{}
		}
		afterMs = last.VerifiedMs
		afterID = last.ID
	}
}

func scanJSONValue(dec *json.Decoder, depth int) error {
	if depth > openVEXMaxJSONDepth {
		return errors.New("vex: JSON nesting depth exceeds limit")
	}
	token, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			keyToken, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return errors.New("vex: invalid JSON object key")
			}
			folded := strings.ToLower(key)
			if _, dup := seen[folded]; dup {
				return fmt.Errorf("vex: duplicate JSON object key %q", key)
			}
			seen[folded] = struct{}{}
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		endToken, err := dec.Token()
		if err != nil {
			return err
		}
		if endToken != json.Delim('}') {
			return errors.New("vex: invalid JSON object terminator")
		}
	case '[':
		for dec.More() {
			if err := scanJSONValue(dec, depth+1); err != nil {
				return err
			}
		}
		endToken, err := dec.Token()
		if err != nil {
			return err
		}
		if endToken != json.Delim(']') {
			return errors.New("vex: invalid JSON array terminator")
		}
	default:
		return errors.New("vex: invalid JSON delimiter")
	}
	return nil
}

func rejectDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanJSONValue(dec, 0); err != nil {
		return err
	}
	token, err := dec.Token()
	if err == io.EOF {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("vex: trailing JSON token %v", token)
}

func isValidRFC3339(value string) bool {
	if value == "" {
		return false
	}
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}

func normalizedVulnName(name string) string {
	return strings.ToUpper(strings.TrimSpace(name))
}

func normalizedProductKey(productID string) string {
	return canonicalProductIdentityKey(productID)
}

func validateOpenVEXStatement(stmt Statement, idx int) error {
	where := fmt.Sprintf("vex: statements[%d]", idx)
	status := strings.TrimSpace(stmt.Status)
	if !isValidVEXStatus(status) {
		return fmt.Errorf("%s: invalid status %q", where, stmt.Status)
	}
	if strings.TrimSpace(stmt.Vulnerability.Name) == "" {
		return fmt.Errorf("%s: vulnerability.name is required", where)
	}
	if len(stmt.Products) == 0 {
		return fmt.Errorf("%s: products must be non-empty", where)
	}
	seenProducts := make(map[string]struct{}, len(stmt.Products))
	for j, product := range stmt.Products {
		productID := strings.TrimSpace(product.ID)
		if productID == "" {
			return fmt.Errorf("%s: products[%d].@id is required", where, j)
		}
		key := normalizedProductKey(productID)
		if _, dup := seenProducts[key]; dup {
			return fmt.Errorf("%s: duplicate product @id %q", where, productID)
		}
		seenProducts[key] = struct{}{}
		seenSubs := make(map[string]struct{}, len(product.Subcomponents))
		for k, sub := range product.Subcomponents {
			subID := strings.TrimSpace(sub.ID)
			if subID == "" {
				return fmt.Errorf("%s: products[%d].subcomponents[%d].@id is required", where, j, k)
			}
			sKey := normalizedProductKey(subID)
			if _, dup := seenSubs[sKey]; dup {
				return fmt.Errorf("%s: duplicate subcomponent @id %q", where, subID)
			}
			seenSubs[sKey] = struct{}{}
		}
	}
	code := stmt.Justification
	if code != "" {
		if !isOfficialNotAffectedJustification(code) {
			return fmt.Errorf("%s: invalid justification %q", where, code)
		}
	}
	switch status {
	case VEXStatusNotAffected:
		hasJustification := code != ""
		hasImpact := strings.TrimSpace(stmt.ImpactStatement) != ""
		if !hasJustification && !hasImpact {
			return fmt.Errorf("%s: not_affected requires justification or impact_statement", where)
		}
	case VEXStatusAffected:
		if code != "" {
			return fmt.Errorf("%s: justification is forbidden for affected", where)
		}
		if strings.TrimSpace(stmt.ActionStatement) == "" {
			return fmt.Errorf("%s: affected requires action_statement", where)
		}
	default:
		if code != "" {
			return fmt.Errorf("%s: justification is forbidden for %s", where, status)
		}
	}
	return nil
}

func validateOpenVEXDocument(doc *Document) error {
	if doc == nil {
		return errors.New("vex: document is required")
	}
	if doc.Context != OpenVEXContext {
		return fmt.Errorf("vex: @context must be %s", OpenVEXContext)
	}
	if strings.TrimSpace(doc.ID) == "" {
		return errors.New("vex: @id is required")
	}
	if strings.TrimSpace(doc.Author) == "" {
		return errors.New("vex: author is required")
	}
	if !isValidRFC3339(doc.Timestamp) {
		return errors.New("vex: timestamp must be a valid RFC3339 timestamp")
	}
	if doc.LastUpdated != "" && !isValidRFC3339(doc.LastUpdated) {
		return errors.New("vex: last_updated must be a valid RFC3339 timestamp")
	}
	if doc.Version < 1 {
		return errors.New("vex: version must be at least 1")
	}
	if len(doc.Statements) < 1 {
		return errors.New("vex: statements must be non-empty")
	}
	if len(doc.Statements) > MaxOpenVEXStatements {
		return fmt.Errorf("vex: statements exceeds maximum %d", MaxOpenVEXStatements)
	}
	type seenStatement struct {
		status        string
		justification string
		impact        string
	}
	seenPairs := make(map[string]seenStatement)
	for i, stmt := range doc.Statements {
		if err := validateOpenVEXStatement(stmt, i); err != nil {
			return err
		}
		status := strings.TrimSpace(stmt.Status)
		justification := stmt.Justification
		impact := strings.TrimSpace(stmt.ImpactStatement)
		for _, product := range stmt.Products {
			pair := normalizedVulnName(stmt.Vulnerability.Name) + "\x00" + normalizedProductKey(product.ID)
			prev, ok := seenPairs[pair]
			if !ok {
				seenPairs[pair] = seenStatement{status: status, justification: justification, impact: impact}
				continue
			}
			if prev.status != status || prev.justification != justification || prev.impact != impact {
				return fmt.Errorf("vex: conflicting statements for %q and %q", stmt.Vulnerability.Name, product.ID)
			}
			return fmt.Errorf("vex: duplicate statement for %q and %q", stmt.Vulnerability.Name, product.ID)
		}
	}
	return nil
}

func ParseAndValidateOpenVEX(data []byte) (*Document, error) {
	if len(data) == 0 {
		return nil, errors.New("vex: document is empty")
	}
	if len(data) > MaxOpenVEXBytes {
		return nil, fmt.Errorf("vex: document exceeds maximum size %d bytes", MaxOpenVEXBytes)
	}
	if err := rejectDuplicateJSONKeys(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var doc Document
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("vex: decode document: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, errors.New("vex: trailing JSON tokens")
		}
		return nil, fmt.Errorf("vex: trailing JSON tokens: %w", err)
	}
	if err := validateOpenVEXDocument(&doc); err != nil {
		return nil, err
	}
	return &doc, nil
}

type parsedPURL struct {
	typ        string
	namespace  string
	name       string
	version    string
	qualifiers string
	subpath    string
}

func parseProductPURL(raw string) (parsedPURL, bool) {
	value := strings.TrimSpace(raw)
	if len(value) < 4 || len(value) > 2048 || !strings.EqualFold(value[:4], "pkg:") {
		return parsedPURL{}, false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return parsedPURL{}, false
		}
	}
	body := value[4:]
	subpath := ""
	if idx := strings.IndexByte(body, '#'); idx >= 0 {
		subpath = body[idx+1:]
		body = body[:idx]
		if subpath == "" || strings.HasPrefix(subpath, "/") || strings.HasSuffix(subpath, "/") {
			return parsedPURL{}, false
		}
		for _, seg := range strings.Split(subpath, "/") {
			if seg == "" || seg == "." || seg == ".." {
				return parsedPURL{}, false
			}
			dec, err := url.PathUnescape(seg)
			if err != nil || dec == "" || dec == "." || dec == ".." || strings.Contains(dec, "/") {
				return parsedPURL{}, false
			}
		}
	}
	qualifiers := ""
	if idx := strings.IndexByte(body, '?'); idx >= 0 {
		qualifiers = body[idx+1:]
		body = body[:idx]
		if qualifiers == "" || strings.HasPrefix(qualifiers, "&") || strings.HasSuffix(qualifiers, "&") || strings.Contains(qualifiers, "&&") {
			return parsedPURL{}, false
		}
		seen := make(map[string]struct{})
		for _, pair := range strings.Split(qualifiers, "&") {
			key, val, ok := strings.Cut(pair, "=")
			if !ok || key == "" || val == "" {
				return parsedPURL{}, false
			}
			lowerKey := strings.ToLower(key)
			for i := 0; i < len(lowerKey); i++ {
				c := lowerKey[i]
				if i == 0 && (c < 'a' || c > 'z') {
					return parsedPURL{}, false
				}
				if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '-' && c != '_' {
					return parsedPURL{}, false
				}
			}
			if _, dup := seen[lowerKey]; dup {
				return parsedPURL{}, false
			}
			seen[lowerKey] = struct{}{}
			if _, err := url.QueryUnescape(val); err != nil {
				return parsedPURL{}, false
			}
		}
	}
	slash := strings.IndexByte(body, '/')
	if slash <= 0 || slash >= len(body)-1 {
		return parsedPURL{}, false
	}
	typ, err := url.PathUnescape(body[:slash])
	if err != nil || typ == "" {
		return parsedPURL{}, false
	}
	rest := body[slash+1:]
	path := rest
	version := ""
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		path = rest[:at]
		verRaw := rest[at+1:]
		if verRaw == "" || strings.Contains(verRaw, "/") {
			return parsedPURL{}, false
		}
		ver, err := url.PathUnescape(verRaw)
		if err != nil || ver == "" {
			return parsedPURL{}, false
		}
		version = ver
	}
	if path == "" {
		return parsedPURL{}, false
	}
	segments := strings.Split(path, "/")
	for _, seg := range segments {
		if seg == "" {
			return parsedPURL{}, false
		}
	}
	nameRaw, err := url.PathUnescape(segments[len(segments)-1])
	if err != nil || nameRaw == "" {
		return parsedPURL{}, false
	}
	nsParts := make([]string, 0, len(segments)-1)
	for _, seg := range segments[:len(segments)-1] {
		decoded, err := url.PathUnescape(seg)
		if err != nil {
			return parsedPURL{}, false
		}
		nsParts = append(nsParts, decoded)
	}
	return parsedPURL{
		typ:        strings.ToLower(typ),
		namespace:  strings.Join(nsParts, "/"),
		name:       nameRaw,
		version:    version,
		qualifiers: qualifiers,
		subpath:    subpath,
	}, true
}

func sanitizePURLLabel(value string) string {
	value = strings.TrimSpace(value)
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-', r == '+':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

func fallbackVEXProductID(identifier, hostID string) string {
	label := sanitizePURLLabel(identifier)
	if strings.TrimSpace(hostID) == "" {
		return "pkg:generic/" + label
	}
	return "pkg:generic/" + label + "@" + sanitizePURLLabel(hostID)
}

func findingVEXProductID(f models.Finding) string {
	_, _, _, pid := models.ExtractFindingProductIdentity(f)
	if pid != "" {
		return pid
	}
	identifier := strings.TrimSpace(f.Fingerprint)
	if identifier == "" {
		identifier = strings.TrimSpace(f.ID)
	}
	if identifier == "" {
		identifier = "finding"
	}
	return fallbackVEXProductID(identifier, f.HostID)
}

func canonicalProductIdentityKey(raw string) string {
	value := strings.TrimSpace(raw)
	if len(value) < 4 || !strings.EqualFold(value[:4], "pkg:") {
		return value
	}
	rest := value[4:]
	if slash := strings.IndexByte(rest, '/'); slash >= 0 {
		return "pkg:" + strings.ToLower(rest[:slash]) + "/" + rest[slash+1:]
	}
	end := len(rest)
	if idx := strings.IndexAny(rest, "?#"); idx >= 0 {
		end = idx
	}
	return "pkg:" + strings.ToLower(rest[:end]) + rest[end:]
}

func validCVEs(list []string) []string {
	out := make([]string, 0, len(list))
	seen := make(map[string]struct{}, len(list))
	for _, raw := range list {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if !cveIDPattern.MatchString(id) {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

type vexCandidate struct {
	vuln    string
	product string
	status  string
	justify string
	impact  string
	action  string
}

func candidatePriority(status string) int {
	switch status {
	case VEXStatusFixed:
		return 4
	case VEXStatusNotAffected:
		return 3
	case VEXStatusUnderInvestigation:
		return 2
	case VEXStatusAffected:
		return 1
	default:
		return 0
	}
}

func candidateSignature(c vexCandidate) string {
	return strings.Join([]string{c.status, c.justify, c.impact, c.action}, "\x00")
}

func canonicalVulnName(raw string) string {
	value := strings.TrimSpace(raw)
	upper := strings.ToUpper(value)
	if cveIDPattern.MatchString(upper) {
		return upper
	}
	return value
}

func addVEXCandidate(candidates map[string]vexCandidate, c vexCandidate) {
	c.vuln = canonicalVulnName(c.vuln)
	c.product = strings.TrimSpace(c.product)
	c.status = strings.TrimSpace(c.status)
	if c.vuln == "" || c.product == "" || !isValidVEXStatus(c.status) {
		return
	}
	switch c.status {
	case VEXStatusNotAffected:
		if c.justify != "" && !isOfficialNotAffectedJustification(c.justify) {
			c.justify = ""
		}
		c.impact = strings.TrimSpace(c.impact)
		if c.justify == "" && c.impact == "" {
			return
		}
		c.action = ""
	case VEXStatusAffected:
		c.justify = ""
		c.impact = ""
		c.action = strings.TrimSpace(c.action)
		if c.action == "" {
			return
		}
	default:
		c.justify = ""
		c.impact = ""
		c.action = ""
	}
	pair := normalizedVulnName(c.vuln) + "\x00" + normalizedProductKey(c.product)
	prev, exists := candidates[pair]
	if !exists {
		candidates[pair] = c
		return
	}
	prevRank, nextRank := candidatePriority(prev.status), candidatePriority(c.status)
	nextSig, prevSig := candidateSignature(c), candidateSignature(prev)
	if nextRank > prevRank || (nextRank == prevRank && nextSig < prevSig) {
		candidates[pair] = c
	}
}

type vexPair struct {
	vuln    string
	product string
}

func coverageProductID(cov models.RiskAcceptanceCoverage) string {
	if pid := strings.TrimSpace(cov.ProductID); pid != "" {
		return pid
	}
	return models.CanonicalProductID(cov.Ecosystem, cov.PackageName, cov.PackageVersion)
}

func coverageMatchesFinding(cov models.RiskAcceptanceCoverage, cveID, productID string, f models.Finding) bool {
	if host := strings.TrimSpace(cov.HostID); host != "" && strings.TrimSpace(f.HostID) != host {
		return false
	}
	if fp := strings.TrimSpace(cov.Fingerprint); fp != "" && strings.TrimSpace(f.Fingerprint) != fp {
		return false
	}
	if !findingHasCVE(f, cveID) {
		return false
	}
	pkgName, pkgVersion, ecosystem, findingProduct := models.ExtractFindingProductIdentity(f)
	if pin := strings.TrimSpace(cov.PackageName); pin != "" && pin != strings.TrimSpace(pkgName) {
		return false
	}
	if pin := strings.TrimSpace(cov.PackageVersion); pin != "" && pin != strings.TrimSpace(pkgVersion) {
		return false
	}
	if pin := strings.TrimSpace(cov.Ecosystem); pin != "" && !strings.EqualFold(pin, strings.TrimSpace(ecosystem)) {
		return false
	}
	if strings.TrimSpace(findingProduct) == "" {
		return false
	}
	pinnedProduct := strings.TrimSpace(cov.ProductID)
	if pinnedProduct == "" {
		pinnedProduct = strings.TrimSpace(productID)
	}
	if pinnedProduct == "" {
		return false
	}
	return canonicalProductIdentityKey(findingProduct) == canonicalProductIdentityKey(pinnedProduct)
}

func acceptanceFindingMatchesCoverageTarget(ra models.RiskAcceptance, f models.Finding) bool {
	target := strings.TrimSpace(ra.TargetValue)
	switch ra.TargetType {
	case models.RiskAcceptanceTargetCVE:
		return target != "" && findingHasCVE(f, target)
	case models.RiskAcceptanceTargetFinding:
		return target != "" && strings.TrimSpace(f.ID) == target
	case models.RiskAcceptanceTargetFingerprint:
		return target != "" && strings.TrimSpace(f.Fingerprint) == target
	default:
		return false
	}
}

type indexedFinding struct {
	finding models.Finding
}

type findingIndex struct {
	byFingerprint     map[string][]indexedFinding
	byHostFingerprint map[string][]indexedFinding
	byCVEProduct      map[string][]indexedFinding
}

func newFindingIndex(findings []models.Finding) *findingIndex {
	idx := &findingIndex{
		byFingerprint:     make(map[string][]indexedFinding, len(findings)),
		byHostFingerprint: make(map[string][]indexedFinding, len(findings)),
		byCVEProduct:      make(map[string][]indexedFinding, len(findings)),
	}
	for _, f := range findings {
		fp := strings.TrimSpace(f.Fingerprint)
		host := strings.TrimSpace(f.HostID)
		_, _, _, pid := models.ExtractFindingProductIdentity(f)
		productKey := ""
		if strings.TrimSpace(pid) != "" {
			productKey = canonicalProductIdentityKey(pid)
		}
		cves := make(map[string]struct{})
		for _, id := range models.ExtractFindingCVEs(f) {
			trimmed := strings.ToUpper(strings.TrimSpace(id))
			if trimmed != "" {
				cves[trimmed] = struct{}{}
			}
		}
		entry := indexedFinding{finding: f}
		if fp != "" {
			idx.byFingerprint[fp] = append(idx.byFingerprint[fp], entry)
			hostKey := host + "\x00" + fp
			idx.byHostFingerprint[hostKey] = append(idx.byHostFingerprint[hostKey], entry)
		}
		if productKey != "" {
			for cve := range cves {
				key := cve + "\x00" + productKey
				idx.byCVEProduct[key] = append(idx.byCVEProduct[key], entry)
			}
		}
	}
	return idx
}

func (idx *findingIndex) candidatesForCoverage(cov models.RiskAcceptanceCoverage, cveID, productID string) []indexedFinding {
	fp := strings.TrimSpace(cov.Fingerprint)
	host := strings.TrimSpace(cov.HostID)
	if fp != "" {
		if host != "" {
			return idx.byHostFingerprint[host+"\x00"+fp]
		}
		return idx.byFingerprint[fp]
	}
	key := strings.ToUpper(strings.TrimSpace(cveID)) + "\x00" + canonicalProductIdentityKey(productID)
	return idx.byCVEProduct[key]
}

type acceptanceCoverageMatch struct {
	vuln    string
	product string
	finding models.Finding
}

func acceptanceCoverageMatches(ra models.RiskAcceptance, coverages []models.RiskAcceptanceCoverage, index *findingIndex) []acceptanceCoverageMatch {
	out := make([]acceptanceCoverageMatch, 0)
	if len(coverages) == 0 || index == nil {
		return out
	}
	seen := make(map[string]struct{})
	target := strings.TrimSpace(ra.TargetValue)
	hostFilter := strings.TrimSpace(ra.HostID)
	for _, cov := range coverages {
		cveID := strings.TrimSpace(cov.CVEID)
		if cveID == "" {
			continue
		}
		if ra.TargetType == models.RiskAcceptanceTargetCVE && !strings.EqualFold(cveID, target) {
			continue
		}
		productID := coverageProductID(cov)
		if productID == "" {
			continue
		}
		for _, entry := range index.candidatesForCoverage(cov, cveID, productID) {
			f := entry.finding
			if hostFilter != "" && strings.TrimSpace(f.HostID) != hostFilter {
				continue
			}
			if !acceptanceFindingMatchesCoverageTarget(ra, f) {
				continue
			}
			if !coverageMatchesFinding(cov, cveID, productID, f) {
				continue
			}
			pairKey := normalizedVulnName(cveID) + "\x00" + canonicalProductIdentityKey(productID)
			key := pairKey + "\x00" + findingCoverageKey(f, cveID)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			out = append(out, acceptanceCoverageMatch{vuln: cveID, product: productID, finding: f})
		}
	}
	return out
}

func acceptanceCoveragePairs(matches []acceptanceCoverageMatch) []vexPair {
	out := make([]vexPair, 0)
	seen := make(map[string]struct{})
	for _, match := range matches {
		vuln := canonicalVulnName(match.vuln)
		product := strings.TrimSpace(match.product)
		if vuln == "" || product == "" {
			continue
		}
		key := normalizedVulnName(vuln) + "\x00" + canonicalProductIdentityKey(product)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, vexPair{vuln: vuln, product: product})
	}
	return out
}

func findingCoverageKey(f models.Finding, cveID string) string {
	return strings.Join([]string{
		strings.TrimSpace(f.ID),
		strings.TrimSpace(f.Fingerprint),
		strings.TrimSpace(f.HostID),
		strings.ToUpper(strings.TrimSpace(cveID)),
	}, "\x00")
}

func pairCoveredForNotAffected(pair vexPair, index *findingIndex, covered map[string]struct{}) bool {
	if index == nil {
		return false
	}
	key := normalizedVulnName(pair.vuln) + "\x00" + canonicalProductIdentityKey(pair.product)
	for _, entry := range index.byCVEProduct[key] {
		f := entry.finding
		if f.Status == models.FindingStatusResolved {
			continue
		}
		if _, ok := covered[findingCoverageKey(f, pair.vuln)]; !ok {
			return false
		}
	}
	return true
}

func uniqueSortedStrings(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func generateAuditParams(workspaceID, actor, docID string, version, count int, acceptances []models.RiskAcceptance, affectedHosts []string, now time.Time) (store.GovernanceAuditAppendParams, error) {
	ids := make([]string, 0, len(acceptances))
	for _, ra := range acceptances {
		if ra.ID != "" {
			ids = append(ids, ra.ID)
		}
	}
	sort.Strings(ids)
	hosts := uniqueSortedStrings(affectedHosts)
	event := models.SecurityLogEvent{
		WorkspaceID: workspaceID,
		Timestamp:   now,
		Source:      "audit",
		Category:    "risk_acceptance.imported",
		Severity:    models.SeverityInfo,
		Actor:       actor,
		Process:     "vex",
		Message:     fmt.Sprintf("imported %d OpenVEX risk acceptances", count),
		Fields: map[string]string{
			"workspace_id":     workspaceID,
			"document_id":      docID,
			"document_version": fmt.Sprintf("%d", version),
			"acceptance_ids":   strings.Join(ids, ","),
			"affected_hosts":   strings.Join(hosts, ","),
		},
	}
	_, params, err := audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	if err != nil {
		return store.GovernanceAuditAppendParams{}, err
	}
	params.Now = now
	return params, nil
}

func GenerateOpenVEX(opts GenerateOptions) (*Document, error) {
	ctx := opts.Context
	if ctx == nil {
		ctx = opts.Ctx
	}
	if ctx == nil {
		ctx = context.Background()
	}
	workspaceID := strings.TrimSpace(opts.WorkspaceID)
	if workspaceID == "" {
		workspaceID = models.DefaultWorkspaceID
	}
	findings := make([]models.Finding, 0, len(opts.Findings))
	seenFindings := make(map[string]struct{})
	addFinding := func(f models.Finding) {
		key := strings.TrimSpace(f.ID)
		if key == "" {
			key = strings.TrimSpace(f.Fingerprint) + "\x00" + strings.TrimSpace(f.HostID)
		}
		if _, ok := seenFindings[key]; ok {
			return
		}
		seenFindings[key] = struct{}{}
		findings = append(findings, f)
	}
	for _, f := range opts.Findings {
		addFinding(f)
	}
	acceptances := make([]models.RiskAcceptance, 0, len(opts.RiskAcceptances)+len(opts.Acceptances))
	seenAcceptances := make(map[string]struct{})
	addAcceptance := func(ra models.RiskAcceptance) {
		key := strings.TrimSpace(ra.ID)
		if key == "" {
			key = strings.Join([]string{string(ra.TargetType), strings.TrimSpace(ra.TargetValue), strings.TrimSpace(ra.HostID), ra.VEXStatus, ra.JustificationCode, ra.ImpactStatement, ra.ExpiresAt.UTC().Format(time.RFC3339Nano)}, "\x00")
		}
		if _, ok := seenAcceptances[key]; ok {
			return
		}
		seenAcceptances[key] = struct{}{}
		acceptances = append(acceptances, ra)
	}
	for _, ra := range opts.RiskAcceptances {
		addAcceptance(ra)
	}
	for _, ra := range opts.Acceptances {
		addAcceptance(ra)
	}
	proofs := make([]models.CaseProof, 0, len(opts.Proofs)+len(opts.VerifiedProofs))
	seenProofs := make(map[string]struct{})
	addProof := func(p models.CaseProof) {
		key := strings.TrimSpace(p.ID)
		if key == "" {
			key = strings.Join([]string{strings.TrimSpace(p.CaseID), strings.TrimSpace(p.ChangeID), strings.TrimSpace(p.ClosureFindingsJSON)}, "\x00")
		}
		if _, ok := seenProofs[key]; ok {
			return
		}
		seenProofs[key] = struct{}{}
		proofs = append(proofs, p)
	}
	for _, p := range opts.Proofs {
		addProof(p)
	}
	for _, p := range opts.VerifiedProofs {
		addProof(p)
	}
	coverages := opts.Coverages
	if opts.Store != nil {
		loadedProofs, err := LoadAllVerifiedProofs(ctx, opts.Store, workspaceID)
		if err != nil {
			return nil, err
		}
		for _, p := range loadedProofs {
			addProof(p)
		}
		loadedAcceptances, err := opts.Store.ListRiskAcceptances(ctx, workspaceID)
		if err != nil {
			return nil, err
		}
		for _, ra := range loadedAcceptances {
			addAcceptance(ra)
		}
		loadedFindings, err := opts.Store.ListFindings(ctx, workspaceID, store.FindingFilter{})
		if err != nil {
			return nil, err
		}
		for _, f := range loadedFindings {
			addFinding(f)
		}
		if coverages == nil {
			loadedCoverages, err := opts.Store.ListWorkspaceRiskAcceptanceCoverages(ctx, workspaceID)
			if err != nil {
				return nil, err
			}
			coverages = loadedCoverages
		}
	}
	now := opts.Now
	if now.IsZero() {
		now = opts.Timestamp
	}
	if now.IsZero() {
		var latest time.Time
		consider := func(t time.Time) {
			if !t.IsZero() && t.After(latest) {
				latest = t
			}
		}
		for _, f := range findings {
			consider(f.LastSeenAt)
			consider(f.FirstSeenAt)
		}
		for _, ra := range acceptances {
			consider(ra.UpdatedAt)
			consider(ra.CreatedAt)
		}
		for _, p := range proofs {
			if p.VerifiedMs > 0 {
				consider(time.UnixMilli(p.VerifiedMs).UTC())
			}
		}
		if latest.IsZero() {
			latest = time.Unix(0, 0).UTC()
		}
		now = latest
	}
	now = now.UTC()
	timestamp := now.Format(time.RFC3339)
	candidates := make(map[string]vexCandidate)
	openFindingKeys := make(map[string]struct{})
	for _, f := range findings {
		if f.Status != models.FindingStatusOpen {
			continue
		}
		cves := validCVEs(models.ExtractFindingCVEs(f))
		if len(cves) == 0 {
			continue
		}
		product := findingVEXProductID(f)
		action := strings.TrimSpace(f.Remediation)
		if action == "" {
			action = "Apply the available remediation and re-scan."
		}
		for _, cve := range cves {
			openFindingKeys[normalizedVulnName(cve)+"\x00"+canonicalProductIdentityKey(product)] = struct{}{}
			addVEXCandidate(candidates, vexCandidate{
				vuln:    cve,
				product: product,
				status:  VEXStatusAffected,
				action:  action,
			})
		}
	}
	coveragesByAcceptance := make(map[string][]models.RiskAcceptanceCoverage, len(coverages))
	for _, cov := range coverages {
		acceptanceID := strings.TrimSpace(cov.AcceptanceID)
		if acceptanceID == "" {
			continue
		}
		coveragesByAcceptance[acceptanceID] = append(coveragesByAcceptance[acceptanceID], cov)
	}
	findingIndex := newFindingIndex(findings)
	type preparedAcceptance struct {
		ra            models.RiskAcceptance
		status        string
		code          string
		justification string
		impact        string
		pairs         []vexPair
	}
	prepared := make([]preparedAcceptance, 0, len(acceptances))
	coveredFindings := make(map[string]struct{})
	for _, ra := range acceptances {
		if !IsActiveAt(ra, now) {
			continue
		}
		status := strings.TrimSpace(ra.VEXStatus)
		code := strings.TrimSpace(ra.JustificationCode)
		if status == JustificationAcceptedBusinessRisk || code == JustificationAcceptedBusinessRisk {
			status = VEXStatusAffected
		}
		matches := acceptanceCoverageMatches(ra, coveragesByAcceptance[strings.TrimSpace(ra.ID)], findingIndex)
		pairs := acceptanceCoveragePairs(matches)
		if len(pairs) == 0 {
			continue
		}
		item := preparedAcceptance{ra: ra, status: status, code: code, pairs: pairs}
		if status == VEXStatusNotAffected {
			if isOfficialNotAffectedJustification(code) {
				item.justification = code
			}
			item.impact = strings.TrimSpace(ra.ImpactStatement)
			if item.justification != "" || item.impact != "" {
				for _, match := range matches {
					coveredFindings[findingCoverageKey(match.finding, match.vuln)] = struct{}{}
				}
			}
		}
		prepared = append(prepared, item)
	}
	for _, item := range prepared {
		ra := item.ra
		switch item.status {
		case VEXStatusNotAffected:
			if item.justification == "" && item.impact == "" {
				continue
			}
			for _, pair := range item.pairs {
				if !pairCoveredForNotAffected(pair, findingIndex, coveredFindings) {
					continue
				}
				addVEXCandidate(candidates, vexCandidate{
					vuln:    pair.vuln,
					product: pair.product,
					status:  VEXStatusNotAffected,
					justify: item.justification,
					impact:  item.impact,
				})
			}
		case VEXStatusUnderInvestigation:
			for _, pair := range item.pairs {
				addVEXCandidate(candidates, vexCandidate{
					vuln:    pair.vuln,
					product: pair.product,
					status:  VEXStatusUnderInvestigation,
				})
			}
		case VEXStatusAffected:
			action := strings.TrimSpace(ra.ImpactStatement)
			if action == "" {
				action = strings.TrimSpace(ra.Justification)
			}
			if action == "" {
				action = "Remediate the vulnerability according to the accepted risk."
			}
			for _, pair := range item.pairs {
				addVEXCandidate(candidates, vexCandidate{
					vuln:    pair.vuln,
					product: pair.product,
					status:  VEXStatusAffected,
					action:  action,
				})
			}
		}
	}
	findingCorrelationKey := func(f models.Finding) string {
		return strings.Join([]string{
			strings.TrimSpace(f.ID),
			strings.TrimSpace(f.HostID),
			strings.TrimSpace(f.Fingerprint),
			fmt.Sprintf("%d", f.FirstSeenAt.UnixMilli()),
		}, "\x00")
	}
	closureCorrelationKey := func(cf models.CaseProofClosureFinding) string {
		return strings.Join([]string{
			strings.TrimSpace(cf.FindingID),
			strings.TrimSpace(cf.HostID),
			strings.TrimSpace(cf.Fingerprint),
			fmt.Sprintf("%d", cf.FirstSeenAt.UnixMilli()),
		}, "\x00")
	}
	findingsByCorrelation := make(map[string][]models.Finding, len(findings))
	for _, f := range findings {
		key := findingCorrelationKey(f)
		findingsByCorrelation[key] = append(findingsByCorrelation[key], f)
	}
	for _, p := range proofs {
		raw := strings.TrimSpace(p.ClosureFindingsJSON)
		if raw == "" {
			continue
		}
		var closures []models.CaseProofClosureFinding
		if err := json.Unmarshal([]byte(raw), &closures); err != nil {
			return nil, fmt.Errorf("vex: decode proof closure findings: %w", err)
		}
		for _, cf := range closures {
			cves := validCVEs(cf.CVEs)
			if len(cves) == 0 {
				continue
			}
			correlated := findingsByCorrelation[closureCorrelationKey(cf)]
			if len(correlated) != 1 {
				continue
			}
			matched := correlated[0]
			product := findingVEXProductID(matched)
			if strings.TrimSpace(product) == "" {
				continue
			}
			for _, cve := range cves {
				if !findingHasCVE(matched, cve) {
					continue
				}
				if _, open := openFindingKeys[normalizedVulnName(cve)+"\x00"+canonicalProductIdentityKey(product)]; open {
					continue
				}
				addVEXCandidate(candidates, vexCandidate{
					vuln:    cve,
					product: product,
					status:  VEXStatusFixed,
				})
			}
		}
	}
	if len(candidates) == 0 {
		return nil, errors.New("vex: no statements generated")
	}
	type statementGroup struct {
		vuln     string
		status   string
		justify  string
		impact   string
		action   string
		products map[string]struct{}
	}
	groups := make(map[string]*statementGroup)
	for _, c := range candidates {
		key := strings.Join([]string{c.vuln, c.status, c.justify, c.impact, c.action}, "\x00")
		group := groups[key]
		if group == nil {
			group = &statementGroup{
				vuln:     c.vuln,
				status:   c.status,
				justify:  c.justify,
				impact:   c.impact,
				action:   c.action,
				products: make(map[string]struct{}),
			}
			groups[key] = group
		}
		group.products[c.product] = struct{}{}
	}
	statements := make([]Statement, 0, len(groups))
	for _, group := range groups {
		productIDs := make([]string, 0, len(group.products))
		for productID := range group.products {
			productIDs = append(productIDs, productID)
		}
		sort.Strings(productIDs)
		products := make([]Product, 0, len(productIDs))
		for _, productID := range productIDs {
			products = append(products, Product{ID: productID})
		}
		statements = append(statements, Statement{
			Vulnerability:   Vulnerability{Name: group.vuln},
			Products:        products,
			Status:          group.status,
			Justification:   group.justify,
			ImpactStatement: group.impact,
			ActionStatement: group.action,
		})
	}
	if len(statements) > MaxOpenVEXStatements {
		return nil, fmt.Errorf("vex: statements exceeds maximum %d", MaxOpenVEXStatements)
	}
	sort.Slice(statements, func(i, j int) bool {
		a, b := statements[i], statements[j]
		if a.Vulnerability.Name != b.Vulnerability.Name {
			return a.Vulnerability.Name < b.Vulnerability.Name
		}
		if a.Status != b.Status {
			return a.Status < b.Status
		}
		if a.Justification != b.Justification {
			return a.Justification < b.Justification
		}
		if a.ImpactStatement != b.ImpactStatement {
			return a.ImpactStatement < b.ImpactStatement
		}
		if a.ActionStatement != b.ActionStatement {
			return a.ActionStatement < b.ActionStatement
		}
		if len(a.Products) > 0 && len(b.Products) > 0 {
			return a.Products[0].ID < b.Products[0].ID
		}
		return len(a.Products) < len(b.Products)
	})
	author := strings.TrimSpace(opts.Author)
	if author == "" {
		author = "Vulnfrog"
	}
	role := strings.TrimSpace(opts.Role)
	if role == "" {
		role = "vendor"
	}
	tooling := strings.TrimSpace(opts.Tooling)
	if tooling == "" {
		tooling = "vulnfrog"
	}
	version := opts.Version
	if version < 1 {
		version = 1
	}
	baseURL := strings.TrimSpace(opts.BaseURL)
	if baseURL == "" {
		baseURL = "https://vulnfrog.local"
	}
	baseURL = strings.TrimRight(baseURL, "/")
	doc := &Document{
		Context:     OpenVEXContext,
		Author:      author,
		Role:        role,
		Timestamp:   timestamp,
		LastUpdated: timestamp,
		Version:     version,
		Tooling:     tooling,
		Statements:  statements,
	}
	canonical := *doc
	canonical.ID = ""
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(encoded)
	doc.ID = baseURL + "/vex/" + workspaceID + "/" + hex.EncodeToString(sum[:])[:16]
	return doc, nil
}

func importDocumentFromOptions(opts ImportOptions) (*Document, error) {
	extract := func(value any) ([]byte, bool, error) {
		if value == nil {
			return nil, false, nil
		}
		switch typed := value.(type) {
		case []byte:
			if len(typed) == 0 {
				return nil, false, nil
			}
			return typed, true, nil
		case json.RawMessage:
			if len(typed) == 0 {
				return nil, false, nil
			}
			return []byte(typed), true, nil
		case string:
			if strings.TrimSpace(typed) == "" {
				return nil, false, nil
			}
			return []byte(typed), true, nil
		case *Document:
			if typed == nil {
				return nil, false, nil
			}
			encoded, err := json.Marshal(typed)
			return encoded, true, err
		case Document:
			encoded, err := json.Marshal(typed)
			return encoded, true, err
		default:
			return nil, false, fmt.Errorf("vex: unsupported document input type %T", value)
		}
	}
	for _, candidate := range []any{opts.Data, opts.RawJSON, opts.Raw, opts.Payload, opts.Body, opts.Document} {
		if candidate == nil {
			continue
		}
		raw, ok, err := extract(candidate)
		if err != nil {
			return nil, err
		}
		if ok {
			return ParseAndValidateOpenVEX(raw)
		}
	}
	return nil, errors.New("vex: document is required")
}

func matchFindingsForProduct(cve, rawProduct string, purl parsedPURL, findings []models.Finding) ([]models.Finding, error) {
	matched := make([]models.Finding, 0)
	rawKey := canonicalProductIdentityKey(rawProduct)
	type meta struct {
		name    string
		version string
		eco     string
		pid     string
	}
	var metaSeen *meta
	for _, f := range findings {
		if f.Status != models.FindingStatusOpen && f.Status != "" {
			continue
		}
		if !findingHasCVE(f, cve) {
			continue
		}
		name, version, ecosystem, pid := models.ExtractFindingProductIdentity(f)
		pid = strings.TrimSpace(pid)
		if pid == "" || canonicalProductIdentityKey(pid) != rawKey {
			continue
		}
		name = strings.TrimSpace(name)
		version = strings.TrimSpace(version)
		ecosystem = strings.TrimSpace(ecosystem)
		fullName := purl.name
		if purl.namespace != "" {
			fullName = purl.namespace + "/" + purl.name
		}
		contradicts := false
		if version != "" && version != purl.version {
			contradicts = true
		}
		if ecosystem != "" && strings.ToLower(ecosystem) != purl.typ {
			contradicts = true
		}
		if name != "" && name != fullName && name != purl.name {
			contradicts = true
		}
		if contradicts {
			return nil, fmt.Errorf("vex: contradictory product evidence for %s and %s", cve, rawProduct)
		}
		m := meta{name: name, version: version, eco: strings.ToLower(ecosystem), pid: canonicalProductIdentityKey(pid)}
		if metaSeen == nil {
			metaCopy := m
			metaSeen = &metaCopy
		} else if *metaSeen != m {
			return nil, fmt.Errorf("vex: ambiguous statement match for %s and %s", cve, rawProduct)
		}
		matched = append(matched, f)
	}
	return matched, nil
}

func importAcceptanceJustification(stmt Statement) string {
	justification := strings.TrimSpace(stmt.ImpactStatement)
	if justification == "" {
		justification = strings.TrimSpace(stmt.Justification)
	}
	if justification == "" {
		justification = "Imported OpenVEX not_affected statement"
	}
	if utf8.RuneCountInString(justification) < 8 {
		justification = "Imported OpenVEX statement: " + justification
	}
	if utf8.RuneCountInString(justification) > 2048 {
		runes := []rune(justification)
		justification = string(runes[:2048])
	}
	return justification
}

func ImportOpenVEX(ctx context.Context, st store.Store, opts ImportOptions) (*ImportResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if st == nil {
		return nil, errors.New("vex: store is required")
	}
	workspaceID := strings.TrimSpace(opts.WorkspaceID)
	if workspaceID == "" {
		return nil, errors.New("vex: workspace_id is required")
	}
	owner := strings.TrimSpace(opts.Owner)
	if owner == "" {
		return nil, errors.New("vex: owner is required")
	}
	approverID := strings.TrimSpace(opts.ApproverID)
	if approverID == "" {
		return nil, errors.New("vex: approver_id is required")
	}
	now := opts.Now
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	expiresAt := opts.ExpiresAt.UTC()
	if err := validateExpiry(expiresAt, opts.Policy, now); err != nil {
		return nil, err
	}
	doc, err := importDocumentFromOptions(opts)
	if err != nil {
		return nil, err
	}
	findings := opts.Findings
	if !opts.FindingsProvided && findings == nil {
		findings, err = st.ListFindings(ctx, workspaceID, store.FindingFilter{})
		if err != nil {
			return nil, err
		}
	}
	items := make([]store.RiskAcceptanceBatchItem, 0)
	allCoverages := make([]models.RiskAcceptanceCoverage, 0)
	actor := strings.TrimSpace(opts.Actor)
	if actor == "" {
		actor = strings.TrimSpace(opts.ActorID)
	}
	if actor == "" {
		actor = owner
	}
	for _, stmt := range doc.Statements {
		if strings.TrimSpace(stmt.Status) != VEXStatusNotAffected {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(stmt.Vulnerability.Name))
		if !cveIDPattern.MatchString(cve) {
			return nil, fmt.Errorf("vex: statement vulnerability %q is not a valid CVE", stmt.Vulnerability.Name)
		}
		matchedFindings := make([]models.Finding, 0)
		seenFindings := make(map[string]struct{})
		for _, product := range stmt.Products {
			rawProduct := strings.TrimSpace(product.ID)
			purl, ok := parseProductPURL(rawProduct)
			if !ok || purl.version == "" {
				return nil, fmt.Errorf("vex: product @id %q is not a versioned PURL", rawProduct)
			}
			matches, err := matchFindingsForProduct(cve, rawProduct, purl, findings)
			if err != nil {
				return nil, err
			}
			if len(matches) == 0 {
				return nil, fmt.Errorf("vex: unmatched statement for %s and %s", cve, rawProduct)
			}
			for _, f := range matches {
				key := strings.Join([]string{strings.TrimSpace(f.ID), strings.TrimSpace(f.Fingerprint), strings.TrimSpace(f.HostID)}, "\x00")
				if _, ok := seenFindings[key]; ok {
					continue
				}
				seenFindings[key] = struct{}{}
				matchedFindings = append(matchedFindings, f)
			}
		}
		if len(matchedFindings) == 0 {
			return nil, fmt.Errorf("vex: unmatched statement for %s", cve)
		}
		acceptanceID := id.New("ra")
		ra := models.RiskAcceptance{
			ID:                acceptanceID,
			WorkspaceID:       workspaceID,
			TargetType:        models.RiskAcceptanceTargetCVE,
			TargetValue:       cve,
			Owner:             owner,
			ApproverID:        approverID,
			ApproverEmail:     strings.TrimSpace(opts.ApproverEmail),
			JustificationCode: strings.TrimSpace(stmt.Justification),
			Justification:     importAcceptanceJustification(stmt),
			VEXStatus:         VEXStatusNotAffected,
			ImpactStatement:   strings.TrimSpace(stmt.ImpactStatement),
			Status:            models.RiskAcceptanceStatusActive,
			ExpiresAt:         expiresAt,
			CreatedAt:         now,
			UpdatedAt:         now,
		}
		if err := ValidateRiskAcceptance(ra, opts.Policy, now); err != nil {
			return nil, err
		}
		coverages := BuildCoveragesForFindings(workspaceID, acceptanceID, ra, matchedFindings)
		if len(coverages) == 0 {
			return nil, fmt.Errorf("vex: no coverage generated for %s", cve)
		}
		items = append(items, store.RiskAcceptanceBatchItem{Acceptance: ra, Coverages: coverages})
		allCoverages = append(allCoverages, coverages...)
	}
	if len(items) == 0 {
		return nil, errors.New("vex: no not_affected statements to import")
	}
	acceptances := make([]models.RiskAcceptance, 0, len(items))
	affectedHostSet := make(map[string]struct{})
	for _, item := range items {
		acceptances = append(acceptances, item.Acceptance)
		for _, cov := range item.Coverages {
			if host := strings.TrimSpace(cov.HostID); host != "" {
				affectedHostSet[host] = struct{}{}
			}
		}
	}
	affectedHosts := make([]string, 0, len(affectedHostSet))
	for host := range affectedHostSet {
		affectedHosts = append(affectedHosts, host)
	}
	sort.Strings(affectedHosts)
	buildAudit := func(recorded []models.RiskAcceptance, hosts []string, at time.Time) (store.GovernanceAuditAppendParams, error) {
		if at.IsZero() {
			at = now
		}
		list := recorded
		if len(list) == 0 {
			list = acceptances
		}
		hostList := hosts
		if len(hostList) == 0 {
			hostList = affectedHosts
		}
		return generateAuditParams(workspaceID, actor, doc.ID, doc.Version, len(list), list, hostList, at.UTC())
	}
	auditParams := store.GovernanceAuditAppendParams{}
	if opts.Audit != nil {
		auditParams = *opts.Audit
		if auditParams.WorkspaceID == "" {
			auditParams.WorkspaceID = workspaceID
		}
		if auditParams.Now.IsZero() {
			auditParams.Now = now
		}
	} else {
		auditParams, err = generateAuditParams(workspaceID, actor, doc.ID, doc.Version, len(acceptances), acceptances, affectedHosts, now)
		if err != nil {
			return nil, err
		}
	}
	res, err := st.CreateRiskAcceptancesBatchAtomic(ctx, store.RiskAcceptanceBatchCreateParams{
		Items:      items,
		Now:        now,
		Audit:      &auditParams,
		BuildAudit: buildAudit,
	})
	if err != nil {
		return nil, err
	}
	out := &ImportResult{
		Document:           doc,
		DocumentID:         doc.ID,
		Acceptances:        acceptances,
		RiskAcceptances:    acceptances,
		Coverages:          allCoverages,
		AffectedHosts:      affectedHosts,
		Count:              len(acceptances),
		Imported:           len(acceptances),
		Created:            len(acceptances),
		AcceptancesCreated: len(acceptances),
	}
	if res != nil {
		if len(res.Acceptances) > 0 {
			out.Acceptances = res.Acceptances
			out.RiskAcceptances = res.Acceptances
		}
		if len(res.AffectedHosts) > 0 {
			out.AffectedHosts = res.AffectedHosts
		}
		out.AuditResult = res.AuditResult
	}
	return out, nil
}
