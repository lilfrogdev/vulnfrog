package saml

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/models"
)

const (
	nsSAMLProtocol  = "urn:oasis:names:tc:SAML:2.0:protocol"
	nsSAMLAssertion = "urn:oasis:names:tc:SAML:2.0:assertion"
	nsSAMLMetadata  = "urn:oasis:names:tc:SAML:2.0:metadata"

	statusSuccess = "urn:oasis:names:tc:SAML:2.0:status:Success"
	confirmBearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer"

	MaxAssertionValidity = 24 * time.Hour
	defaultClockSkew     = 120
	maxClockSkew         = 300
)

var (
	ErrSAMLInvalidXML           = errors.New("saml: invalid xml")
	ErrSAMLWrappingDetected     = errors.New("saml: xml wrapping detected")
	ErrSAMLUnsigned             = errors.New("saml: assertion unsigned")
	ErrSAMLInvalidSignature     = errors.New("saml: invalid signature")
	ErrSAMLInvalidAssertion     = errors.New("saml: invalid assertion")
	ErrSAMLInvalidStatus        = errors.New("saml: invalid response status")
	ErrSAMLInvalidIssuer        = errors.New("saml: invalid issuer")
	ErrSAMLExpired              = errors.New("saml: assertion expired")
	ErrSAMLNotYetValid          = errors.New("saml: assertion not yet valid")
	ErrSAMLInvalidLifetime      = errors.New("saml: assertion lifetime exceeds maximum")
	ErrSAMLInvalidAudience      = errors.New("saml: invalid audience")
	ErrSAMLInResponseToMismatch = errors.New("saml: inresponseTo mismatch")
	ErrSAMLDestinationMismatch  = errors.New("saml: destination mismatch")
	ErrSAMLRecipientMismatch    = errors.New("saml: recipient mismatch")
	ErrSAMLInvalidNameID        = errors.New("saml: invalid nameid")
	ErrSAMLNoAuthnStatement     = errors.New("saml: missing authn statement")
	ErrSAMLConflictEmail        = errors.New("saml: conflicting email attributes")
	ErrSAMLInvalidEmail         = errors.New("saml: invalid or missing email")
	ErrSAMLDomainNotAllowed     = errors.New("saml: email domain is not allowed")
	ErrSAMLRoleDenied           = errors.New("saml: user is not authorized for any role")
	ErrSAMLInvalidConfig        = errors.New("saml: invalid provider config")
	ErrSAMLProviderDisabled     = errors.New("saml: provider is disabled")
	ErrSAMLAuthnRequest         = errors.New("saml: invalid authn request")
	ErrSAMLMetadata             = errors.New("saml: invalid metadata")
)

type VerifiedAssertion struct {
	AssertionID            string
	ResponseID             string
	Issuer                 string
	Subject                string
	NameID                 string
	NameIDFormat           string
	Email                  string
	Groups                 []string
	Role                   string
	IssueInstant           time.Time
	NotBefore              time.Time
	NotOnOrAfter           time.Time
	ConditionsNotOnOrAfter time.Time
	SubjectNotOnOrAfter    time.Time
	SessionNotOnOrAfter    *time.Time
	ReplayExpiresAt        time.Time
	ResponseSigned         bool
	AssertionSigned        bool
}

func clockSkewDuration(provider models.SAMLProvider) time.Duration {
	secs := provider.ClockSkewSeconds
	if secs < 0 {
		secs = defaultClockSkew
	} else if secs > maxClockSkew {
		secs = maxClockSkew
	}
	return time.Duration(secs) * time.Second
}

func VerifySAMLResponseBase64(encoded string, provider models.SAMLProvider, req models.SAMLAuthnRequest, now time.Time) (*VerifiedAssertion, error) {
	raw, err := DecodeSAMLResponseBase64(encoded)
	if err != nil {
		return nil, err
	}
	return VerifySAMLResponse(raw, provider, req, now)
}

func VerifySAMLResponse(rawXML []byte, provider models.SAMLProvider, req models.SAMLAuthnRequest, now time.Time) (*VerifiedAssertion, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	now = now.UTC()
	spEntityID := strings.TrimSpace(provider.SPEntityID)
	idpEntityID := strings.TrimSpace(provider.IDPEntityID)
	if spEntityID == "" || idpEntityID == "" {
		return nil, fmt.Errorf("%w: sp and idp entity ids are required", ErrSAMLInvalidConfig)
	}
	keys, err := parsePinnedPublicKeys(provider.IDPCertsPEM)
	if err != nil {
		return nil, err
	}
	root, err := parseXML(rawXML, false)
	if err != nil {
		return nil, err
	}
	if root.ns != nsSAMLProtocol || root.local != "Response" {
		return nil, fmt.Errorf("%w: root must be saml Response", ErrSAMLWrappingDetected)
	}
	responseID, ok := root.attr("ID")
	if !ok || strings.TrimSpace(responseID) == "" {
		return nil, fmt.Errorf("%w: response id required", ErrSAMLWrappingDetected)
	}
	if err := checkGlobalIDUniqueness(root); err != nil {
		return nil, err
	}
	if len(collectElements(root, nsSAMLAssertion, "EncryptedAssertion")) > 0 {
		return nil, fmt.Errorf("%w: encrypted assertion rejected", ErrSAMLWrappingDetected)
	}
	assertions := collectElements(root, nsSAMLAssertion, "Assertion")
	if len(assertions) != 1 {
		return nil, fmt.Errorf("%w: expected exactly one assertion", ErrSAMLWrappingDetected)
	}
	assertion := assertions[0]
	if assertion.parent != root {
		return nil, fmt.Errorf("%w: assertion must be direct response child", ErrSAMLWrappingDetected)
	}
	assertionID, ok := assertion.attr("ID")
	if !ok || strings.TrimSpace(assertionID) == "" {
		return nil, fmt.Errorf("%w: assertion id required", ErrSAMLWrappingDetected)
	}
	responseSigned, assertionSigned, err := verifyDocumentSignatures(root, assertion, keys)
	if err != nil {
		return nil, err
	}
	skew := clockSkewDuration(provider)
	destination, ok := root.attr("Destination")
	if !ok || req.ACSURL == "" || !constantTimeEqual(destination, req.ACSURL) {
		return nil, ErrSAMLDestinationMismatch
	}
	inResponseTo, ok := root.attr("InResponseTo")
	if !ok || inResponseTo == "" || req.RequestID == "" || !constantTimeEqual(inResponseTo, req.RequestID) {
		return nil, ErrSAMLInResponseToMismatch
	}
	statusNodes := childElements(root, nsSAMLProtocol, "Status")
	if len(statusNodes) != 1 {
		return nil, ErrSAMLInvalidStatus
	}
	codeNodes := childElements(statusNodes[0], nsSAMLProtocol, "StatusCode")
	if len(codeNodes) != 1 {
		return nil, ErrSAMLInvalidStatus
	}
	code, ok := codeNodes[0].attr("Value")
	if !ok || code != statusSuccess {
		return nil, ErrSAMLInvalidStatus
	}
	respIssuers := childElements(root, nsSAMLAssertion, "Issuer")
	if len(respIssuers) > 1 {
		return nil, ErrSAMLInvalidIssuer
	}
	if len(respIssuers) == 1 {
		text, err := respIssuers[0].textOnly()
		if err != nil || strings.TrimSpace(text) != idpEntityID {
			return nil, ErrSAMLInvalidIssuer
		}
	}
	assertionIssuers := childElements(assertion, nsSAMLAssertion, "Issuer")
	if len(assertionIssuers) != 1 {
		return nil, ErrSAMLInvalidIssuer
	}
	issuerText, err := assertionIssuers[0].textOnly()
	if err != nil || strings.TrimSpace(issuerText) != idpEntityID {
		return nil, ErrSAMLInvalidIssuer
	}
	issueInstantRaw, ok := assertion.attr("IssueInstant")
	if !ok {
		return nil, fmt.Errorf("%w: missing issue instant", ErrSAMLInvalidAssertion)
	}
	issueInstant, err := parseSAMLTime(issueInstantRaw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid issue instant", ErrSAMLInvalidAssertion)
	}
	if issueInstant.After(now.Add(skew)) {
		return nil, ErrSAMLNotYetValid
	}
	conditionsNodes := childElements(assertion, nsSAMLAssertion, "Conditions")
	if len(conditionsNodes) != 1 {
		return nil, fmt.Errorf("%w: expected one conditions element", ErrSAMLInvalidAssertion)
	}
	conditions := conditionsNodes[0]
	var condNotBefore time.Time
	if nbRaw, ok := conditions.attr("NotBefore"); ok {
		nb, err := parseSAMLTime(nbRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid conditions notbefore", ErrSAMLInvalidAssertion)
		}
		if now.Add(skew).Before(nb) {
			return nil, ErrSAMLNotYetValid
		}
		condNotBefore = nb
	}
	condNOARaw, ok := conditions.attr("NotOnOrAfter")
	if !ok {
		return nil, fmt.Errorf("%w: missing conditions notonorafter", ErrSAMLInvalidAssertion)
	}
	condNOA, err := parseSAMLTime(condNOARaw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid conditions notonorafter", ErrSAMLInvalidAssertion)
	}
	if !now.Add(-skew).Before(condNOA) {
		return nil, ErrSAMLExpired
	}
	if condNOA.After(issueInstant.Add(MaxAssertionValidity)) || condNOA.After(now.Add(MaxAssertionValidity)) {
		return nil, ErrSAMLInvalidLifetime
	}
	audRestrictions := childElements(conditions, nsSAMLAssertion, "AudienceRestriction")
	if len(audRestrictions) == 0 {
		return nil, ErrSAMLInvalidAudience
	}
	for _, ar := range audRestrictions {
		audiences := childElements(ar, nsSAMLAssertion, "Audience")
		matched := false
		for _, aud := range audiences {
			text, err := aud.textOnly()
			if err != nil {
				return nil, ErrSAMLInvalidAudience
			}
			if strings.TrimSpace(text) == spEntityID {
				matched = true
				break
			}
		}
		if !matched {
			return nil, ErrSAMLInvalidAudience
		}
	}
	subjectNodes := childElements(assertion, nsSAMLAssertion, "Subject")
	if len(subjectNodes) != 1 {
		return nil, fmt.Errorf("%w: expected one subject", ErrSAMLInvalidAssertion)
	}
	subject := subjectNodes[0]
	nameIDs := childElements(subject, nsSAMLAssertion, "NameID")
	if len(nameIDs) != 1 {
		return nil, ErrSAMLInvalidNameID
	}
	nameIDText, err := nameIDs[0].textOnly()
	if err != nil {
		return nil, ErrSAMLInvalidNameID
	}
	nameID := strings.TrimSpace(nameIDText)
	if nameID == "" {
		return nil, ErrSAMLInvalidNameID
	}
	nameIDFormat := strings.TrimSpace(provider.NameIDFormat)
	if v, ok := nameIDs[0].attr("Format"); ok && strings.TrimSpace(v) != "" {
		nameIDFormat = strings.TrimSpace(v)
	}
	if nameIDFormat == "" {
		nameIDFormat = defaultNameIDFormat
	}
	confirmations := childElements(subject, nsSAMLAssertion, "SubjectConfirmation")
	if len(confirmations) != 1 {
		return nil, fmt.Errorf("%w: expected one subject confirmation", ErrSAMLInvalidAssertion)
	}
	confirmation := confirmations[0]
	method, ok := confirmation.attr("Method")
	if !ok || method != confirmBearer {
		return nil, fmt.Errorf("%w: unsupported subject confirmation method", ErrSAMLInvalidAssertion)
	}
	confDataNodes := childElements(confirmation, nsSAMLAssertion, "SubjectConfirmationData")
	if len(confDataNodes) != 1 {
		return nil, fmt.Errorf("%w: expected one subject confirmation data", ErrSAMLInvalidAssertion)
	}
	confData := confDataNodes[0]
	recipient, ok := confData.attr("Recipient")
	if !ok || req.ACSURL == "" || !constantTimeEqual(recipient, req.ACSURL) {
		return nil, ErrSAMLRecipientMismatch
	}
	subjInResponseTo, ok := confData.attr("InResponseTo")
	if !ok || subjInResponseTo == "" || req.RequestID == "" || !constantTimeEqual(subjInResponseTo, req.RequestID) {
		return nil, ErrSAMLInResponseToMismatch
	}
	if nbRaw, ok := confData.attr("NotBefore"); ok {
		nb, err := parseSAMLTime(nbRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid subject notbefore", ErrSAMLInvalidAssertion)
		}
		if now.Add(skew).Before(nb) {
			return nil, ErrSAMLNotYetValid
		}
	}
	subjNOARaw, ok := confData.attr("NotOnOrAfter")
	if !ok {
		return nil, fmt.Errorf("%w: missing subject notonorafter", ErrSAMLInvalidAssertion)
	}
	subjNOA, err := parseSAMLTime(subjNOARaw)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid subject notonorafter", ErrSAMLInvalidAssertion)
	}
	if !now.Add(-skew).Before(subjNOA) {
		return nil, ErrSAMLExpired
	}
	if subjNOA.After(issueInstant.Add(MaxAssertionValidity)) || subjNOA.After(now.Add(MaxAssertionValidity)) {
		return nil, ErrSAMLInvalidLifetime
	}
	authnStatements := childElements(assertion, nsSAMLAssertion, "AuthnStatement")
	if len(authnStatements) == 0 {
		return nil, ErrSAMLNoAuthnStatement
	}
	var sessionNotOnOrAfter *time.Time
	for _, stmt := range authnStatements {
		authnInstantRaw, ok := stmt.attr("AuthnInstant")
		if !ok {
			return nil, fmt.Errorf("%w: missing authn instant", ErrSAMLInvalidAssertion)
		}
		authnInstant, err := parseSAMLTime(authnInstantRaw)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid authn instant", ErrSAMLInvalidAssertion)
		}
		if authnInstant.After(now.Add(skew)) {
			return nil, ErrSAMLNotYetValid
		}
		if sessRaw, ok := stmt.attr("SessionNotOnOrAfter"); ok {
			sess, err := parseSAMLTime(sessRaw)
			if err != nil {
				return nil, fmt.Errorf("%w: invalid session expiry", ErrSAMLInvalidAssertion)
			}
			if !now.Add(-skew).Before(sess) {
				return nil, ErrSAMLExpired
			}
			if sessionNotOnOrAfter == nil || sess.Before(*sessionNotOnOrAfter) {
				copied := sess
				sessionNotOnOrAfter = &copied
			}
		}
	}
	email, groups, err := extractSAMLAttributes(assertion, provider, nameID, nameIDFormat)
	if err != nil {
		return nil, err
	}
	if len(provider.AllowedDomains) > 0 && !EmailDomainAllowed(email, provider.AllowedDomains) {
		return nil, ErrSAMLDomainNotAllowed
	}
	role, err := mapSAMLRole(provider, groups)
	if err != nil {
		return nil, err
	}
	replayExpires := condNOA
	if subjNOA.After(replayExpires) {
		replayExpires = subjNOA
	}
	replayExpires = replayExpires.Add(skew)
	return &VerifiedAssertion{
		AssertionID:            assertionID,
		ResponseID:             responseID,
		Issuer:                 idpEntityID,
		Subject:                nameID,
		NameID:                 nameID,
		NameIDFormat:           nameIDFormat,
		Email:                  email,
		Groups:                 groups,
		Role:                   role,
		IssueInstant:           issueInstant,
		NotBefore:              condNotBefore,
		NotOnOrAfter:           condNOA,
		ConditionsNotOnOrAfter: condNOA,
		SubjectNotOnOrAfter:    subjNOA,
		SessionNotOnOrAfter:    sessionNotOnOrAfter,
		ReplayExpiresAt:        replayExpires,
		ResponseSigned:         responseSigned,
		AssertionSigned:        assertionSigned,
	}, nil
}

func extractSAMLAttributes(assertion *xmlNode, provider models.SAMLProvider, nameID, nameIDFormat string) (string, []string, error) {
	groupAttr := strings.TrimSpace(provider.GroupAttribute)
	if groupAttr == "" {
		groupAttr = "groups"
	}
	emailAttr := strings.TrimSpace(provider.EmailAttribute)
	if emailAttr == "" {
		emailAttr = "email"
	}
	var groupValues []string
	var emailValues []string
	for _, stmt := range childElements(assertion, nsSAMLAssertion, "AttributeStatement") {
		for _, attrNode := range childElements(stmt, nsSAMLAssertion, "Attribute") {
			name, ok := attrNode.attr("Name")
			if !ok {
				continue
			}
			name = strings.TrimSpace(name)
			if name != groupAttr && name != emailAttr {
				continue
			}
			for _, valNode := range childElements(attrNode, nsSAMLAssertion, "AttributeValue") {
				text, err := valNode.textOnly()
				if err != nil {
					return "", nil, fmt.Errorf("%w: invalid attribute value", ErrSAMLInvalidAssertion)
				}
				val := strings.TrimSpace(text)
				if val == "" {
					continue
				}
				if name == groupAttr {
					groupValues = append(groupValues, val)
				} else {
					emailValues = append(emailValues, val)
				}
			}
		}
	}
	emailSet := make(map[string]string)
	for _, raw := range emailValues {
		norm, ok := normalizeEmail(raw)
		if !ok {
			return "", nil, ErrSAMLInvalidEmail
		}
		emailSet[norm] = norm
	}
	if len(emailSet) > 1 {
		return "", nil, ErrSAMLConflictEmail
	}
	nameIDEmail, nameIDIsEmail := normalizeEmail(nameID)
	if strings.Contains(nameID, "@") && !nameIDIsEmail && len(emailSet) == 0 {
		return "", nil, ErrSAMLInvalidEmail
	}
	var email string
	if len(emailSet) == 1 {
		for k := range emailSet {
			email = k
		}
		if nameIDIsEmail && nameIDFormat == defaultNameIDFormat && nameIDEmail != email {
			return "", nil, ErrSAMLConflictEmail
		}
	} else {
		if !nameIDIsEmail {
			return "", nil, ErrSAMLInvalidEmail
		}
		email = nameIDEmail
	}
	seenGroups := make(map[string]bool)
	groups := make([]string, 0, len(groupValues))
	for _, g := range groupValues {
		if !seenGroups[g] {
			seenGroups[g] = true
			groups = append(groups, g)
		}
	}
	return email, groups, nil
}

func canonicalSAMLRole(role string) (string, int, bool) {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin":
		return models.SystemRoleAdmin, 3, true
	case "operator", "member":
		return models.SystemRoleMember, 2, true
	case "viewer":
		return models.SystemRoleViewer, 1, true
	default:
		return "", 0, false
	}
}

func mapSAMLRole(provider models.SAMLProvider, groups []string) (string, error) {
	bestRole := ""
	bestRank := 0
	for _, group := range groups {
		if mapped, ok := provider.RoleMappings[group]; ok {
			role, rank, valid := canonicalSAMLRole(mapped)
			if !valid {
				continue
			}
			if rank > bestRank {
				bestRole = role
				bestRank = rank
			}
		}
	}
	if bestRole != "" {
		return bestRole, nil
	}
	if def := strings.TrimSpace(provider.DefaultRole); def != "" {
		role, _, valid := canonicalSAMLRole(def)
		if !valid {
			return "", ErrSAMLRoleDenied
		}
		return role, nil
	}
	return "", ErrSAMLRoleDenied
}

func EmailDomainAllowed(email string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	norm, ok := normalizeEmail(email)
	if !ok {
		return false
	}
	at := strings.LastIndexByte(norm, '@')
	if at < 0 || at == len(norm)-1 {
		return false
	}
	domain := norm[at+1:]
	for _, rule := range allowed {
		r := strings.ToLower(strings.TrimSpace(rule))
		if r == "" {
			continue
		}
		if strings.HasPrefix(r, ".") {
			if len(domain) > len(r) && strings.HasSuffix(domain, r) {
				return true
			}
			continue
		}
		if domain == r {
			return true
		}
	}
	return false
}

func normalizeEmail(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" || len(s) > 320 || hasControlChars(s) || strings.ContainsAny(s, " \t\r\n") {
		return "", false
	}
	if strings.Count(s, "@") != 1 {
		return "", false
	}
	at := strings.IndexByte(s, '@')
	local := s[:at]
	domain := s[at+1:]
	if local == "" || domain == "" || len(local) > 64 {
		return "", false
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") || strings.Contains(domain, "..") {
		return "", false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", false
		}
	}
	return s, true
}

func parseSAMLTime(raw string) (time.Time, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return time.Time{}, fmt.Errorf("%w: invalid datetime", ErrSAMLInvalidAssertion)
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: invalid datetime", ErrSAMLInvalidAssertion)
	}
	return t.UTC(), nil
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
