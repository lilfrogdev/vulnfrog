package api_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/api"
	"github.com/lilfrogdev/vulnfrog/internal/auth"
	"github.com/lilfrogdev/vulnfrog/internal/auth/saml"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

type samlTestSigner struct {
	key     crypto.Signer
	certPEM []byte
	alg     string
}

func newSAMLTestSigner(t *testing.T, kind string) *samlTestSigner {
	t.Helper()
	var (
		key crypto.Signer
		alg string
		err error
	)
	switch kind {
	case "rsa":
		var rsaKey *rsa.PrivateKey
		rsaKey, err = rsa.GenerateKey(rand.Reader, 2048)
		key = rsaKey
		alg = "rsa-sha256"
	case "ecdsa":
		var ecKey *ecdsa.PrivateKey
		ecKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		key = ecKey
		alg = "ecdsa-sha256"
	default:
		t.Fatalf("unsupported signer kind %q", kind)
	}
	if err != nil {
		t.Fatalf("generate %s key: %v", kind, err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-idp"},
		NotBefore:             time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return &samlTestSigner{
		key:     key,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		alg:     alg,
	}
}

func idpMetadataXML(t *testing.T, signer *samlTestSigner, entityID, ssoURL string) string {
	t.Helper()
	block, _ := pem.Decode(signer.certPEM)
	if block == nil {
		t.Fatal("decode cert pem")
	}
	return fmt.Sprintf(`<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="%s">`+
		`<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">`+
		`<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>`+
		`<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>`+
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>`+
		`</md:IDPSSODescriptor></md:EntityDescriptor>`, entityID, base64.StdEncoding.EncodeToString(block.Bytes), ssoURL)
}

func createSAMLProvider(t *testing.T, env *testEnv, signer *samlTestSigner, name, entityID, ssoURL string) models.SAMLProvider {
	t.Helper()
	var provider models.SAMLProvider
	resp := env.request(http.MethodPost, "/api/v1/saml/providers", map[string]any{
		"name":             name,
		"enabled":          true,
		"sp_entity_id":     "https://hub.test/saml/sp",
		"idp_metadata_xml": idpMetadataXML(t, signer, entityID, ssoURL),
		"group_attribute":  "groups",
		"email_attribute":  "email",
		"role_mappings":    map[string]string{"admins": "member", "viewers": "viewer"},
		"default_role":     "viewer",
		"auto_provision":   true,
		"allowed_domains":  []string{"corp.example.com"},
	}, "", &provider)
	requireStatus(t, resp, http.StatusCreated)
	if provider.ID == "" || provider.IDPEntityID != entityID || provider.IDPSSOURL != ssoURL || provider.IDPCertsPEM == "" {
		t.Fatalf("unexpected provider: %+v", provider)
	}
	return provider
}

func samlResponseXML(provider models.SAMLProvider, requestID, acsURL, assertionID, email string, groups []string, now time.Time) string {
	issue := now.Add(-30 * time.Second).UTC().Format(time.RFC3339)
	notBefore := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	notOnOrAfter := now.Add(10 * time.Minute).UTC().Format(time.RFC3339)
	subjectNotOnOrAfter := now.Add(12 * time.Minute).UTC().Format(time.RFC3339)
	authnInstant := now.Add(-20 * time.Second).UTC().Format(time.RFC3339)
	groupValues := make([]string, 0, len(groups))
	for _, group := range groups {
		groupValues = append(groupValues, fmt.Sprintf(`<saml:AttributeValue>%s</saml:AttributeValue>`, group))
	}
	nameIDFormat := provider.NameIDFormat
	if nameIDFormat == "" {
		nameIDFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
	}
	return fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="%s" Destination="%s" InResponseTo="%s">`+
		`<saml:Issuer>%s</saml:Issuer>`+
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>`+
		`<saml:Assertion ID="%s" Version="2.0" IssueInstant="%s">`+
		`<saml:Issuer>%s</saml:Issuer>`+
		`<saml:Subject><saml:NameID Format="%s">%s</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="%s" Recipient="%s" InResponseTo="%s"/></saml:SubjectConfirmation></saml:Subject>`+
		`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s"><saml:AudienceRestriction><saml:Audience>%s</saml:Audience></saml:AudienceRestriction></saml:Conditions>`+
		`<saml:AuthnStatement AuthnInstant="%s" SessionIndex="_sess1"/>`+
		`<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>%s</saml:AttributeValue></saml:Attribute><saml:Attribute Name="groups">%s</saml:Attribute></saml:AttributeStatement>`+
		`</saml:Assertion></samlp:Response>`,
		issue, acsURL, requestID, provider.IDPEntityID, assertionID, issue, provider.IDPEntityID, nameIDFormat, email,
		subjectNotOnOrAfter, acsURL, requestID, notBefore, notOnOrAfter, provider.SPEntityID, authnInstant, email, strings.Join(groupValues, ""))
}

var samlRequestIDPattern = regexp.MustCompile(`ID="([^"]+)"`)

func beginSAMLLogin(t *testing.T, env *testEnv, browser *http.Client, providerID string) (relayState, requestID, cookieValue string) {
	t.Helper()
	resp, err := browser.Get(env.server.URL + "/auth/saml/" + providerID + "/login?return_to=/cases")
	if err != nil {
		t.Fatalf("SAML login GET: %v", err)
	}
	body := ioReadAllClose(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("SAML login status = %d, body=%s", resp.StatusCode, body)
	}
	location := resp.Header.Get("Location")
	parsed, err := url.Parse(location)
	if err != nil {
		t.Fatalf("parse login redirect: %v", err)
	}
	relayState = parsed.Query().Get("RelayState")
	encodedRequest := parsed.Query().Get("SAMLRequest")
	if relayState == "" || len(relayState) > 80 || encodedRequest == "" {
		t.Fatalf("unexpected login redirect query: %s", location)
	}
	reqXML, err := saml.DecodeSAMLRequestRedirect(encodedRequest)
	if err != nil {
		t.Fatalf("decode authn request: %v", err)
	}
	match := samlRequestIDPattern.FindSubmatch(reqXML)
	if len(match) != 2 {
		t.Fatalf("request id missing from authn request: %s", reqXML)
	}
	requestID = string(match[1])
	for _, cookie := range resp.Cookies() {
		if cookie.Name == "vf_saml_tx" {
			cookieValue = cookie.Value
			if cookie.Path != "/auth/saml" || cookie.MaxAge != 600 || !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Secure {
				t.Fatalf("unexpected SAML tx cookie attributes: %+v", cookie)
			}
		}
	}
	if cookieValue == "" {
		t.Fatal("vf_saml_tx cookie missing")
	}
	return relayState, requestID, cookieValue
}

func ioReadAllClose(body interface{ Read([]byte) (int, error) }) string {
	var buf strings.Builder
	tmp := make([]byte, 4096)
	for {
		n, err := body.Read(tmp)
		if n > 0 {
			buf.Write(tmp[:n])
		}
		if err != nil {
			return buf.String()
		}
	}
}

func completeSAMLAcs(t *testing.T, env *testEnv, browser *http.Client, provider models.SAMLProvider, signer *samlTestSigner, relayState, requestID, email string, groups []string, now time.Time) (*http.Response, string) {
	t.Helper()
	return completeSAMLAcsWithAssertionID(t, env, browser, provider, signer, relayState, requestID, "_assert1", email, groups, now)
}

func completeSAMLAcsWithAssertionID(t *testing.T, env *testEnv, browser *http.Client, provider models.SAMLProvider, signer *samlTestSigner, relayState, requestID, assertionID, email string, groups []string, now time.Time) (*http.Response, string) {
	t.Helper()
	acsURL := "http://hub.test/auth/saml/" + provider.ID + "/acs"
	rawXML := samlResponseXML(provider, requestID, acsURL, assertionID, email, groups, now)
	return postSignedSAMLXML(t, env.server.URL+"/auth/saml/"+provider.ID+"/acs", browser, provider, signer, relayState, assertionID, rawXML)
}

func postSignedSAMLXML(t *testing.T, targetURL string, client *http.Client, provider models.SAMLProvider, signer *samlTestSigner, relayState, assertionID, rawXML string) (*http.Response, string) {
	t.Helper()
	signed, err := saml.SignXML([]byte(rawXML), assertionID, signer.key, signer.alg, signer.certPEM)
	if err != nil {
		t.Fatalf("sign SAML assertion: %v", err)
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(signed)}, "RelayState": {relayState}}
	resp, err := client.PostForm(targetURL, form)
	if err != nil {
		t.Fatalf("SAML ACS POST: %v", err)
	}
	body := ioReadAllClose(resp.Body)
	resp.Body.Close()
	return resp, body
}

func samlBrowser(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	return &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestSAMLSPInitiatedFlowWorkspaceBoundAndOAuthPinned(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()

	resp := env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Other", "slug": "other"}, "", nil)
	requireStatus(t, resp, http.StatusCreated)

	rsaSigner := newSAMLTestSigner(t, "rsa")
	provider := createSAMLProvider(t, env, rsaSigner, "Corp IdP", "https://idp.example.com", "https://idp.example.com/sso")

	resp, metaBody := env.rawRequest(http.MethodGet, "/auth/saml/"+provider.ID+"/metadata", nil, "")
	requireStatus(t, resp, http.StatusOK)
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "application/samlmetadata+xml") {
		t.Fatalf("metadata content type = %q", ct)
	}
	if !strings.Contains(string(metaBody), "http://hub.test/auth/saml/"+provider.ID+"/acs") {
		t.Fatalf("metadata missing trusted ACS URL: %s", metaBody)
	}

	unconfigured := api.NewServer(api.Options{Store: env.store, Auth: env.auth, DisableRateLimit: true})
	unconfiguredServer := httptest.NewServer(unconfigured.Handler())
	t.Cleanup(unconfiguredServer.Close)
	if resp, _ := http.Get(unconfiguredServer.URL + "/auth/saml/" + provider.ID + "/metadata"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured metadata status = %d, want 503", resp.StatusCode)
	} else {
		resp.Body.Close()
	}
	if resp, _ := http.Get(unconfiguredServer.URL + "/auth/saml/" + provider.ID + "/login"); resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unconfigured login status = %d, want 503", resp.StatusCode)
	} else {
		resp.Body.Close()
	}

	browser := samlBrowser(t)
	relayState, requestID, txCookie := beginSAMLLogin(t, env, browser, provider.ID)
	now := time.Now().UTC()
	resp, body := completeSAMLAcs(t, env, browser, provider, rsaSigner, relayState, requestID, "alice@corp.example.com", []string{"admins"}, now)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "/cases" {
		t.Fatalf("SAML ACS status=%d location=%q body=%s", resp.StatusCode, resp.Header.Get("Location"), body)
	}

	var me struct {
		Principal struct {
			ID            string `json:"id"`
			UserID        string `json:"user_id"`
			WorkspaceID   string `json:"workspace_id"`
			AllWorkspaces bool   `json:"all_workspaces"`
		} `json:"principal"`
	}
	resp, raw := requestWithClientRaw(t, browser, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, nil)
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &me); err != nil {
		t.Fatalf("decode auth me: %v: %s", err, raw)
	}
	if me.Principal.UserID == "" || me.Principal.AllWorkspaces || me.Principal.WorkspaceID != models.DefaultWorkspaceID {
		t.Fatalf("SAML session not workspace-bound: %+v", me.Principal)
	}

	// Replay of the same assertion/transaction is rejected.
	replayClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	acsURL := "http://hub.test/auth/saml/" + provider.ID + "/acs"
	rawXML := samlResponseXML(provider, requestID, acsURL, "_assert1", "alice@corp.example.com", []string{"admins"}, now)
	signed, err := saml.SignXML([]byte(rawXML), "_assert1", rsaSigner.key, rsaSigner.alg, rsaSigner.certPEM)
	if err != nil {
		t.Fatalf("sign replay assertion: %v", err)
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(signed)}, "RelayState": {relayState}}
	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/auth/saml/"+provider.ID+"/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "vf_saml_tx="+txCookie)
	resp, err = replayClient.Do(req)
	if err != nil {
		t.Fatalf("replay ACS: %v", err)
	}
	ioReadAllClose(resp.Body)
	resp.Body.Close()
	requireStatus(t, resp, http.StatusUnauthorized)

	// Cross-workspace access is blocked for a workspace-bound SAML session.
	role, err := env.store.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleMember)
	if err != nil {
		if err := env.store.EnsureSystemRoles(ctx, "ws_other"); err != nil {
			t.Fatalf("seed other roles: %v", err)
		}
		role, err = env.store.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleMember)
		if err != nil {
			t.Fatalf("other member role: %v", err)
		}
	}
	if err := env.store.UpsertWorkspaceMember(ctx, "ws_other", me.Principal.UserID, role.ID); err != nil {
		t.Fatalf("add SAML user to other workspace: %v", err)
	}
	resp, raw = requestWithClientRaw(t, browser, http.MethodGet, env.server.URL+"/api/v1/hosts?workspace=ws_other", nil, nil)
	requireStatus(t, resp, http.StatusForbidden)
	resp, raw = requestWithClientRaw(t, browser, http.MethodGet, env.server.URL+"/api/v1/workspaces", nil, nil)
	requireStatus(t, resp, http.StatusOK)
	if strings.Contains(string(raw), "ws_other") {
		t.Fatalf("workspace-bound session listed other workspace: %s", raw)
	}

	// OAuth consent is pinned to the bound workspace and rejects another workspace.
	var registration map[string]any
	resp = env.request(http.MethodPost, "/oauth/register", map[string]any{
		"client_name":   "SAML Test Client",
		"redirect_uris": []string{"http://127.0.0.1:9999/callback"},
	}, "", &registration)
	requireStatus(t, resp, http.StatusCreated)
	clientID, _ := registration["client_id"].(string)
	if clientID == "" {
		t.Fatalf("oauth registration missing client_id: %+v", registration)
	}
	_, challenge := oauthPKCE(t)
	authorizeParams := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {"http://127.0.0.1:9999/callback"},
		"scope":                 {"read"},
		"state":                 {"saml-state"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
	resp, consentBody := oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+authorizeParams.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("oauth consent GET status=%d body=%s", resp.StatusCode, consentBody)
	}
	if strings.Contains(consentBody, `value="ws_other"`) {
		t.Fatalf("consent page exposed non-bound workspace: %s", consentBody)
	}
	csrf := oauthCSRF(t, consentBody)
	formParams := url.Values{}
	for key, values := range authorizeParams {
		formParams[key] = append([]string(nil), values...)
	}
	formParams.Set("csrf_token", csrf)
	formParams.Set("decision", "approve")
	formParams.Set("workspace_id", "ws_other")
	resp, deniedBody := oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", formParams)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-workspace oauth approve status=%d body=%s", resp.StatusCode, deniedBody)
	}
	resp, consentBody = oauthGet(t, browser, env.server.URL+"/oauth/authorize?"+authorizeParams.Encode())
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second consent GET status=%d body=%s", resp.StatusCode, consentBody)
	}
	csrf = oauthCSRF(t, consentBody)
	formParams.Set("csrf_token", csrf)
	formParams.Set("workspace_id", "")
	resp, approvedBody := oauthPostForm(t, browser, env.server.URL+"/oauth/authorize", formParams)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("bound oauth approve status=%d body=%s", resp.StatusCode, approvedBody)
	}
	redirected, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || redirected.Query().Get("code") == "" {
		t.Fatalf("bound oauth approve location=%q err=%v", resp.Header.Get("Location"), err)
	}

	// Disabled provider rejects login.
	resp = env.request(http.MethodPut, "/api/v1/saml/providers/"+provider.ID, map[string]any{"enabled": false}, "", nil)
	requireStatus(t, resp, http.StatusOK)
	disabledBrowser := samlBrowser(t)
	resp, err = disabledBrowser.Get(env.server.URL + "/auth/saml/" + provider.ID + "/login")
	if err != nil {
		t.Fatalf("disabled login GET: %v", err)
	}
	ioReadAllClose(resp.Body)
	resp.Body.Close()
	requireStatus(t, resp, http.StatusForbidden)

	// ECDSA-signed assertion flow for a second provider.
	ecdsaSigner := newSAMLTestSigner(t, "ecdsa")
	ecdsaProvider := createSAMLProvider(t, env, ecdsaSigner, "Corp ECDSA", "https://idp-ecdsa.example.com", "https://idp-ecdsa.example.com/sso")
	ecdsaBrowser := samlBrowser(t)
	relay, reqID, _ := beginSAMLLogin(t, env, ecdsaBrowser, ecdsaProvider.ID)
	resp, body = completeSAMLAcs(t, env, ecdsaBrowser, ecdsaProvider, ecdsaSigner, relay, reqID, "bob@corp.example.com", []string{"admins"}, time.Now().UTC())
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("ECDSA ACS status=%d body=%s", resp.StatusCode, body)
	}
}

func requestWithClientRaw(t *testing.T, client *http.Client, method, rawURL string, body []byte, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	var reader *strings.Reader
	if body != nil {
		reader = strings.NewReader(string(body))
	} else {
		reader = strings.NewReader("")
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request %s %s: %v", method, rawURL, err)
	}
	raw := []byte(ioReadAllClose(resp.Body))
	resp.Body.Close()
	return resp, raw
}

func scimAuthHeaders(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
		"Content-Type":  "application/scim+json",
	}
}

func TestSCIMProvisioningRevocationAndGroupCeiling(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()

	var createdToken struct {
		Token    models.SCIMToken `json:"token"`
		RawToken string           `json:"raw_token"`
	}
	resp := env.request(http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "okta", "expires_days": 30}, "", &createdToken)
	requireStatus(t, resp, http.StatusCreated)
	requireNoStoreHeaders(t, resp)
	if createdToken.RawToken == "" || !strings.HasPrefix(createdToken.RawToken, "vf_scim_") || createdToken.Token.ID == "" {
		t.Fatalf("unexpected SCIM token response: %+v", createdToken)
	}
	_, rawTokens := env.rawRequest(http.MethodGet, "/api/v1/scim/tokens", nil, "")
	if strings.Contains(string(rawTokens), createdToken.RawToken) || strings.Contains(string(rawTokens), "token_hash") {
		t.Fatalf("SCIM token list leaked raw token or hash: %s", rawTokens)
	}
	_, readKey := createTestAPIKey(t, env, "members-reader", []string{models.PermMembersRead})
	resp = env.request(http.MethodPost, "/api/v1/scim/tokens", map[string]any{"name": "denied"}, readKey, nil)
	requireStatus(t, resp, http.StatusForbidden)

	scimToken := createdToken.RawToken
	var scimBob struct {
		ID       string `json:"id"`
		UserName string `json:"userName"`
		Active   bool   `json:"active"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Users", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "bob@corp.example.com",
		"externalId":  "ext-bob",
		"displayName": "Bob Example",
		"emails":      []map[string]any{{"value": "bob@corp.example.com", "primary": true}},
		"active":      true,
	}, scimToken, &scimBob)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(scimBob.ID, "scu_") || !scimBob.Active {
		t.Fatalf("unexpected SCIM user: %+v", scimBob)
	}
	scimUser, err := env.store.GetSCIMUser(ctx, models.DefaultWorkspaceID, scimBob.ID)
	if err != nil || scimUser == nil || scimUser.UserID == "" {
		t.Fatalf("load SCIM user: %+v err=%v", scimUser, err)
	}
	bobID := scimUser.UserID
	hash, err := auth.HashPassword("bobpassword123")
	if err != nil {
		t.Fatalf("hash bob password: %v", err)
	}
	if err := env.store.UpdateUserPasswordHash(ctx, bobID, hash, time.Now().UTC()); err != nil {
		t.Fatalf("set bob password: %v", err)
	}
	bobUser, err := env.store.GetUserByIDGlobal(ctx, bobID)
	if err != nil || bobUser == nil {
		t.Fatalf("load bob user: %+v err=%v", bobUser, err)
	}
	bobSession, err := env.auth.CreateSessionTokenContext(ctx, *bobUser)
	if err != nil {
		t.Fatalf("create bob session: %v", err)
	}
	oauthRaw := "vfo_scim_test_token"
	now := time.Now().UTC()
	if err := env.store.CreateOAuthToken(ctx, models.OAuthToken{
		ID:          id.New("otok"),
		TokenHash:   env.auth.HashToken(oauthRaw),
		ClientID:    "test-client",
		UserID:      bobID,
		WorkspaceID: models.DefaultWorkspaceID,
		Scope:       "read",
		Permissions: []string{models.PermFindingsRead},
		ExpiresAt:   now.Add(time.Hour),
		CreatedAt:   now,
	}); err != nil {
		t.Fatalf("create bob oauth token: %v", err)
	}
	bobKey, bobKeyRaw, err := env.auth.CreateAPIKeyForUser(ctx, models.DefaultWorkspaceID, bobID, "bob-api-key", []string{models.PermFindingsRead}, nil)
	if err != nil || bobKey == nil || bobKey.UserID != bobID {
		t.Fatalf("create bob API key: %+v err=%v", bobKey, err)
	}

	resp = env.request(http.MethodPost, "/api/v1/workspaces", map[string]any{"name": "Other", "slug": "other"}, "", nil)
	requireStatus(t, resp, http.StatusCreated)
	if err := env.store.EnsureSystemRoles(ctx, "ws_other"); err != nil {
		t.Fatalf("seed other roles: %v", err)
	}
	otherRole, err := env.store.GetWorkspaceRoleByName(ctx, "ws_other", models.SystemRoleMember)
	if err != nil {
		t.Fatalf("other member role: %v", err)
	}
	if err := env.store.UpsertWorkspaceMember(ctx, "ws_other", bobID, otherRole.ID); err != nil {
		t.Fatalf("add bob to other workspace: %v", err)
	}
	otherUser := *bobUser
	otherUser.WorkspaceID = "ws_other"
	otherSession, err := env.auth.CreateSessionTokenContext(ctx, otherUser)
	if err != nil {
		t.Fatalf("create other workspace session: %v", err)
	}

	noJar := &http.Client{}
	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, map[string]string{"Cookie": "vf_session=" + bobSession})
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, oauthRaw, nil)
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, bobKeyRaw, nil)
	requireStatus(t, resp, http.StatusOK)

	var putBob struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	resp = env.request(http.MethodPut, "/scim/v2/Users/"+scimBob.ID, map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "bob@corp.example.com",
		"externalId":  "ext-bob",
		"displayName": "Bob Example",
		"emails":      []map[string]any{{"value": "bob@corp.example.com", "primary": true}},
	}, scimToken, &putBob)
	requireStatus(t, resp, http.StatusOK)
	if putBob.ID != scimBob.ID || !putBob.Active {
		t.Fatalf("SCIM PUT omitting active deactivated user: %+v", putBob)
	}
	storedBob, err := env.store.GetSCIMUser(ctx, models.DefaultWorkspaceID, scimBob.ID)
	if err != nil || storedBob == nil || !storedBob.Active {
		t.Fatalf("SCIM PUT omitting active mutated stored user: %+v err=%v", storedBob, err)
	}
	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, map[string]string{"Cookie": "vf_session=" + bobSession})
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, oauthRaw, nil)
	requireStatus(t, resp, http.StatusOK)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, bobKeyRaw, nil)
	requireStatus(t, resp, http.StatusOK)

	var patched struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	resp = env.request(http.MethodPatch, "/scim/v2/Users/"+scimBob.ID, map[string]any{
		"schemas": []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
		"Operations": []map[string]any{{
			"op":    "replace",
			"path":  "active",
			"value": false,
		}},
	}, scimToken, &patched)
	requireStatus(t, resp, http.StatusOK)
	if patched.Active {
		t.Fatalf("SCIM patch did not deactivate user: %+v", patched)
	}

	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/auth/me", nil, map[string]string{"Cookie": "vf_session=" + bobSession})
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, oauthRaw, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
	resp, _ = env.requestRawWithClient(noJar, http.MethodGet, "/api/v1/findings", nil, bobKeyRaw, nil)
	requireStatus(t, resp, http.StatusUnauthorized)

	resp = env.request(http.MethodPost, "/api/v1/auth/login", map[string]any{"email": "bob@corp.example.com", "password": "bobpassword123"}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	var inviteResp struct {
		RawToken string `json:"raw_token"`
	}
	resp = env.request(http.MethodPost, "/api/v1/invites", map[string]any{"email": "bob@corp.example.com", "role_name": "member"}, "", &inviteResp)
	requireStatus(t, resp, http.StatusCreated)
	resp = env.request(http.MethodPost, "/api/v1/invites/accept", map[string]any{"token": inviteResp.RawToken, "password": "bobpassword123"}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/hosts?workspace="+url.QueryEscape(models.DefaultWorkspaceID), nil, map[string]string{"Cookie": "vf_session=" + otherSession})
	requireStatus(t, resp, http.StatusForbidden)
	resp, _ = requestWithClientRaw(t, noJar, http.MethodGet, env.server.URL+"/api/v1/hosts", nil, map[string]string{"Cookie": "vf_session=" + otherSession})
	requireStatus(t, resp, http.StatusOK)

	resp = env.request(http.MethodDelete, "/scim/v2/Users/"+scimBob.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNoContent)
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+scimBob.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNotFound)

	var scimCharlie struct {
		ID string `json:"id"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Users", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "charlie@corp.example.com",
		"externalId":  "ext-charlie",
		"displayName": "Charlie Example",
		"emails":      []map[string]any{{"value": "charlie@corp.example.com", "primary": true}},
		"active":      true,
	}, scimToken, &scimCharlie)
	requireStatus(t, resp, http.StatusCreated)
	var group struct {
		ID          string `json:"id"`
		DisplayName string `json:"displayName"`
		Members     []struct {
			Value string `json:"value"`
		} `json:"members"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Engineering",
		"members":     []map[string]string{{"value": scimCharlie.ID}},
	}, scimToken, &group)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(group.ID, "scg_") {
		t.Fatalf("unexpected SCIM group: %+v", group)
	}
	var mappings struct {
		Groups []models.SCIMGroup `json:"groups"`
	}
	resp = env.request(http.MethodGet, "/api/v1/scim/group-mappings", nil, "", &mappings)
	requireStatus(t, resp, http.StatusOK)
	if len(mappings.Groups) != 1 || mappings.Groups[0].ID != group.ID {
		t.Fatalf("unexpected SCIM group mappings: %+v", mappings.Groups)
	}
	resp = env.request(http.MethodPut, "/api/v1/scim/group-mappings/"+group.ID, map[string]any{"mapped_role": "owner"}, "", nil)
	requireStatus(t, resp, http.StatusForbidden)

	ownerScimResult, err := env.store.ProvisionOrUpdateSCIMUserAtomic(ctx, store.SCIMUserUpsertParams{
		WorkspaceID: models.DefaultWorkspaceID,
		SCIMUserID:  id.New("scu"),
		UserName:    "admin@example.com",
		Email:       "admin@example.com",
		DisplayName: "Admin Owner",
		Active:      true,
		IsCreate:    true,
		Now:         time.Now().UTC(),
	})
	if err != nil || ownerScimResult == nil {
		t.Fatalf("provision owner SCIM user: %+v err=%v", ownerScimResult, err)
	}
	resp = env.request(http.MethodPost, "/scim/v2/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Owners",
		"members":     []map[string]string{{"value": ownerScimResult.User.ID}},
	}, scimToken, &group)
	requireStatus(t, resp, http.StatusCreated)
	ownersGroupID := group.ID

	_, adminSession := createMemberUser(t, env, "admin2@example.com", "admin2pass123", models.SystemRoleAdmin)
	resp, _ = requestWithClientRaw(t, noJar, http.MethodPut, env.server.URL+"/api/v1/scim/group-mappings/"+ownersGroupID, []byte(`{"mapped_role":"member"}`), map[string]string{
		"Content-Type": "application/json",
		"Cookie":       "vf_session=" + adminSession,
	})
	requireStatus(t, resp, http.StatusForbidden)
	var mappedGroup models.SCIMGroup
	// Admin role can map a group whose members are plain members.
	var regularGroup struct {
		ID string `json:"id"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Groups", map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:Group"},
		"displayName": "Regulars",
		"members":     []map[string]string{{"value": scimCharlie.ID}},
	}, scimToken, &regularGroup)
	requireStatus(t, resp, http.StatusCreated)
	resp, raw := requestWithClientRaw(t, noJar, http.MethodPut, env.server.URL+"/api/v1/scim/group-mappings/"+regularGroup.ID, []byte(`{"mapped_role":"member"}`), map[string]string{
		"Content-Type": "application/json",
		"Cookie":       "vf_session=" + adminSession,
	})
	requireStatus(t, resp, http.StatusOK)
	if err := json.Unmarshal(raw, &mappedGroup); err != nil || mappedGroup.MappedRole != "member" {
		t.Fatalf("unexpected mapped group: %+v err=%v raw=%s", mappedGroup, err, raw)
	}

	var revokeResp struct {
		Revoked bool   `json:"revoked"`
		ID      string `json:"id"`
	}
	resp = env.request(http.MethodDelete, "/api/v1/scim/tokens/"+createdToken.Token.ID, nil, "", &revokeResp)
	requireStatus(t, resp, http.StatusOK)
	requireNoStoreHeaders(t, resp)
	if !revokeResp.Revoked || revokeResp.ID != createdToken.Token.ID {
		t.Fatalf("unexpected revoke response: %+v", revokeResp)
	}
	resp = env.request(http.MethodGet, "/scim/v2/Users", nil, scimToken, nil)
	requireStatus(t, resp, http.StatusUnauthorized)
}

func TestSAMLAssertionReplayRejectedAcrossTransactions(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	signer := newSAMLTestSigner(t, "rsa")
	provider := createSAMLProvider(t, env, signer, "Replay IdP", "https://idp-replay.example.com", "https://idp-replay.example.com/sso")

	firstBrowser := samlBrowser(t)
	relayOne, reqOne, _ := beginSAMLLogin(t, env, firstBrowser, provider.ID)
	secondBrowser := samlBrowser(t)
	relayTwo, reqTwo, _ := beginSAMLLogin(t, env, secondBrowser, provider.ID)
	now := time.Now().UTC()

	resp, body := completeSAMLAcsWithAssertionID(t, env, firstBrowser, provider, signer, relayOne, reqOne, "_assert_replay", "replay-one@corp.example.com", []string{"admins"}, now)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("first assertion status=%d body=%s", resp.StatusCode, body)
	}
	resp, body = completeSAMLAcsWithAssertionID(t, env, secondBrowser, provider, signer, relayTwo, reqTwo, "_assert_replay", "replay-two@corp.example.com", []string{"admins"}, now)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed assertion status=%d body=%s, want 401", resp.StatusCode, body)
	}
}

func TestSAMLACSMidTransactionConfigChangeRejected(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	signer := newSAMLTestSigner(t, "rsa")
	provider := createSAMLProvider(t, env, signer, "Config Change IdP", "https://idp-change.example.com", "https://idp-change.example.com/sso")

	browser := samlBrowser(t)
	relayState, requestID, txCookie := beginSAMLLogin(t, env, browser, provider.ID)
	other := api.NewServer(api.Options{
		Store:              env.store,
		Auth:               env.auth,
		BaseURL:            "https://other.test",
		DisableRateLimit:   true,
		AllowHTTPBootstrap: true,
	})
	otherServer := httptest.NewServer(other.Handler())
	t.Cleanup(otherServer.Close)

	now := time.Now().UTC()
	changesACS := "https://other.test/auth/saml/" + provider.ID + "/acs"
	rawXML := samlResponseXML(provider, requestID, changesACS, "_assert_acs_change", "change@corp.example.com", []string{"admins"}, now)
	signed, err := saml.SignXML([]byte(rawXML), "_assert_acs_change", signer.key, signer.alg, signer.certPEM)
	if err != nil {
		t.Fatalf("sign SAML assertion: %v", err)
	}
	form := url.Values{"SAMLResponse": {base64.StdEncoding.EncodeToString(signed)}, "RelayState": {relayState}}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequest(http.MethodPost, otherServer.URL+"/auth/saml/"+provider.ID+"/acs", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("build ACS request: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Cookie", "vf_saml_tx="+txCookie)
	resp, err := noRedirect.Do(req)
	if err != nil {
		t.Fatalf("ACS POST: %v", err)
	}
	body := ioReadAllClose(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("mid-transaction ACS change status=%d body=%s, want 401", resp.StatusCode, body)
	}
}

func TestSAMLProviderClockSkewZeroPreserved(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	ctx := context.Background()
	signer := newSAMLTestSigner(t, "rsa")
	var zeroProvider models.SAMLProvider
	resp := env.request(http.MethodPost, "/api/v1/saml/providers", map[string]any{
		"name":               "Zero Skew IdP",
		"enabled":            true,
		"sp_entity_id":       "https://hub.test/saml/sp",
		"idp_metadata_xml":   idpMetadataXML(t, signer, "https://idp-zero.example.com", "https://idp-zero.example.com/sso"),
		"group_attribute":    "groups",
		"email_attribute":    "email",
		"role_mappings":      map[string]string{"admins": "member"},
		"default_role":       "viewer",
		"auto_provision":     true,
		"allowed_domains":    []string{"corp.example.com"},
		"clock_skew_seconds": 0,
	}, "", &zeroProvider)
	requireStatus(t, resp, http.StatusCreated)
	if zeroProvider.ClockSkewSeconds != 0 {
		t.Fatalf("clock_skew_seconds=%d, want 0", zeroProvider.ClockSkewSeconds)
	}
	stored, err := env.store.GetSAMLProvider(ctx, models.DefaultWorkspaceID, zeroProvider.ID)
	if err != nil || stored == nil || stored.ClockSkewSeconds != 0 {
		t.Fatalf("stored provider clock_skew_seconds=%+v err=%v", stored, err)
	}
	var updated models.SAMLProvider
	resp = env.request(http.MethodPut, "/api/v1/saml/providers/"+zeroProvider.ID, map[string]any{"name": "Zero Skew IdP Renamed"}, "", &updated)
	requireStatus(t, resp, http.StatusOK)
	if updated.ClockSkewSeconds != 0 {
		t.Fatalf("clock_skew_seconds=%d after partial update, want 0", updated.ClockSkewSeconds)
	}
	defaultProvider := createSAMLProvider(t, env, signer, "Default Skew IdP", "https://idp-default.example.com", "https://idp-default.example.com/sso")
	if defaultProvider.ClockSkewSeconds != 120 {
		t.Fatalf("default clock_skew_seconds=%d, want 120", defaultProvider.ClockSkewSeconds)
	}

	browser := samlBrowser(t)
	relayState, requestID, _ := beginSAMLLogin(t, env, browser, zeroProvider.ID)
	now := time.Now().UTC()
	rawXML := samlResponseXML(zeroProvider, requestID, "http://hub.test/auth/saml/"+zeroProvider.ID+"/acs", "_assert_zero_skew", "skew-zero@corp.example.com", []string{"admins"}, now)
	past := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	future := now.Add(30 * time.Second).UTC().Format(time.RFC3339)
	rawXML = strings.Replace(rawXML, `NotBefore="`+past+`"`, `NotBefore="`+future+`"`, 1)
	resp, body := postSignedSAMLXML(t, env.server.URL+"/auth/saml/"+zeroProvider.ID+"/acs", browser, zeroProvider, signer, relayState, "_assert_zero_skew", rawXML)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("zero skew future NotBefore status=%d body=%s, want 401", resp.StatusCode, body)
	}

	defaultBrowser := samlBrowser(t)
	relayDefault, reqDefault, _ := beginSAMLLogin(t, env, defaultBrowser, defaultProvider.ID)
	rawDefault := samlResponseXML(defaultProvider, reqDefault, "http://hub.test/auth/saml/"+defaultProvider.ID+"/acs", "_assert_default_skew", "skew-default@corp.example.com", []string{"admins"}, now)
	pastDefault := now.Add(-5 * time.Minute).UTC().Format(time.RFC3339)
	futureDefault := now.Add(30 * time.Second).UTC().Format(time.RFC3339)
	rawDefault = strings.Replace(rawDefault, `NotBefore="`+pastDefault+`"`, `NotBefore="`+futureDefault+`"`, 1)
	resp, body = postSignedSAMLXML(t, env.server.URL+"/auth/saml/"+defaultProvider.ID+"/acs", defaultBrowser, defaultProvider, signer, relayDefault, "_assert_default_skew", rawDefault)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("default skew future NotBefore status=%d body=%s, want 302", resp.StatusCode, body)
	}
}

func TestSCIMHTTPReprovisioningAfterDelete(t *testing.T) {
	t.Parallel()
	env := newTestEnv(t)
	env.setupAdmin()
	scimToken := createSCIMTokenForTest(t, env)
	payload := map[string]any{
		"schemas":     []string{"urn:ietf:params:scim:schemas:core:2.0:User"},
		"userName":    "reprovision@corp.example.com",
		"externalId":  "ext-reprovision",
		"displayName": "Reprovision User",
		"emails":      []map[string]any{{"value": "reprovision@corp.example.com", "primary": true}},
		"active":      true,
	}
	var first struct {
		ID string `json:"id"`
	}
	resp := env.request(http.MethodPost, "/scim/v2/Users", payload, scimToken, &first)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(first.ID, "scu_") {
		t.Fatalf("first SCIM user id=%q", first.ID)
	}
	resp = env.request(http.MethodDelete, "/scim/v2/Users/"+first.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNoContent)
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+first.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNotFound)

	var second struct {
		ID     string `json:"id"`
		Active bool   `json:"active"`
	}
	resp = env.request(http.MethodPost, "/scim/v2/Users", payload, scimToken, &second)
	requireStatus(t, resp, http.StatusCreated)
	if !strings.HasPrefix(second.ID, "scu_") || second.ID == first.ID || !second.Active {
		t.Fatalf("reprovisioned SCIM user=%+v first=%+v", second, first)
	}
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+first.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusNotFound)
	resp = env.request(http.MethodGet, "/scim/v2/Users/"+second.ID, nil, scimToken, nil)
	requireStatus(t, resp, http.StatusOK)
}
