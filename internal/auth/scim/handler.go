package scim

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilfrogdev/vulnfrog/internal/audit"
	"github.com/lilfrogdev/vulnfrog/internal/id"
	"github.com/lilfrogdev/vulnfrog/internal/models"
	"github.com/lilfrogdev/vulnfrog/internal/store"
)

const (
	scimContentType     = "application/scim+json"
	scimJSONContentType = "application/json"
	scimPrefix          = "/scim/v2/"
	maxBodyBytes        = 1 << 20
	maxPatchOperations  = 100
	touchThrottle       = time.Minute
)

const (
	userSchemaURI         = "urn:ietf:params:scim:schemas:core:2.0:User"
	groupSchemaURI        = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaResourceURI     = "urn:ietf:params:scim:schemas:core:2.0:Schema"
	resourceTypeSchemaURI = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	serviceConfigURI      = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	listResponseURI       = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	patchOpURI            = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	errorResponseURI      = "urn:ietf:params:scim:api:messages:2.0:Error"
)

type HandlerOptions struct {
	Store   store.Store
	Audit   *audit.Service
	BaseURL func(*http.Request) string
	Now     func() time.Time
}

type Handler struct {
	store     store.Store
	audit     *audit.Service
	baseURL   func(*http.Request) string
	now       func() time.Time
	touchMu   sync.Mutex
	lastTouch map[string]time.Time
}

func NewHandler(opts HandlerOptions) *Handler {
	h := &Handler{
		store:   opts.Store,
		audit:   opts.Audit,
		baseURL: opts.BaseURL,
		now:     opts.Now,
	}
	if h.now == nil {
		h.now = time.Now
	}
	return h
}

func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	if mux == nil {
		return
	}
	mux.Handle(scimPrefix, h)
}

func GenerateSCIMToken() (raw, hash, prefix string, err error) {
	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", "", "", err
	}
	raw = "vf_scim_" + base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(raw))
	hash = hex.EncodeToString(sum[:])
	prefix = raw
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	return raw, hash, prefix, nil
}

type scimProblem struct {
	status   int
	scimType string
	detail   string
}

func (p *scimProblem) Error() string {
	if p == nil {
		return ""
	}
	return p.detail
}

func newProblem(status int, scimType, detail string) *scimProblem {
	return &scimProblem{status: status, scimType: scimType, detail: detail}
}

type scimErrorResponse struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail"`
}

func writeSCIMJSON(w http.ResponseWriter, status int, payload any) {
	data, err := json.Marshal(payload)
	if err != nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	w.Header().Set("Content-Type", scimContentType)
	w.WriteHeader(status)
	if status != http.StatusNoContent {
		_, _ = w.Write(data)
	}
}

func writeSCIMError(w http.ResponseWriter, status int, scimType, detail string) {
	payload := scimErrorResponse{
		Schemas:  []string{errorResponseURI},
		Status:   strconv.Itoa(status),
		ScimType: scimType,
		Detail:   detail,
	}
	data, err := json.Marshal(payload)
	if err != nil {
		data = []byte(`{"schemas":["` + errorResponseURI + `"],"status":"500","detail":"internal server error"}`)
	}
	w.Header().Set("Content-Type", scimContentType)
	w.WriteHeader(status)
	if status != http.StatusNoContent {
		_, _ = w.Write(data)
	}
}

func writeProblem(w http.ResponseWriter, prob *scimProblem) {
	if prob == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	writeSCIMError(w, prob.status, prob.scimType, prob.detail)
}

func writeStoreError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrLastOwner):
		writeSCIMError(w, http.StatusConflict, "mutability", "cannot remove or demote the last workspace owner")
	case errors.Is(err, store.ErrConflict):
		writeSCIMError(w, http.StatusConflict, "uniqueness", "resource already exists")
	case errors.Is(err, store.ErrNotFound), errors.Is(err, store.ErrSCIMNotFound):
		writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
	case errors.Is(err, store.ErrForbidden):
		writeSCIMError(w, http.StatusForbidden, "", "forbidden")
	case errors.Is(err, store.ErrSCIMUserDisabled):
		writeSCIMError(w, http.StatusConflict, "mutability", "user is disabled")
	default:
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
	}
}

func (h *Handler) baseForRequest(r *http.Request) string {
	if h.baseURL != nil {
		if base := strings.TrimSpace(h.baseURL(r)); base != "" {
			return strings.TrimRight(base, "/")
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", scimContentType)
	if h == nil || h.store == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "scim handler unavailable")
		return
	}
	if !strings.HasPrefix(r.URL.Path, scimPrefix) {
		writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
		return
	}
	tok, ok := h.authenticate(w, r)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, scimPrefix)
	if rest == "" {
		writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
		return
	}
	segs := strings.Split(rest, "/")
	if len(segs) > 2 {
		writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
		return
	}
	resource := segs[0]
	id := ""
	if len(segs) == 2 {
		id = segs[1]
		if id == "" {
			writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
			return
		}
	}
	switch resource {
	case "ServiceProviderConfig":
		if len(segs) != 1 {
			writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
			return
		}
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		h.handleServiceProviderConfig(w, r)
	case "Schemas":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		h.handleSchemas(w, r, id, len(segs) == 2)
	case "ResourceTypes":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, http.MethodGet)
			return
		}
		h.handleResourceTypes(w, r, id, len(segs) == 2)
	case "Users":
		h.dispatchUsers(w, r, tok, id, len(segs) == 2)
	case "Groups":
		h.dispatchGroups(w, r, tok, id, len(segs) == 2)
	default:
		writeSCIMError(w, http.StatusNotFound, "notFound", "resource not found")
	}
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	if allow != "" {
		w.Header().Set("Allow", allow)
	}
	writeSCIMError(w, http.StatusMethodNotAllowed, "", "method not allowed")
}

func (h *Handler) dispatchUsers(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string, hasID bool) {
	if !hasID {
		switch r.Method {
		case http.MethodGet:
			h.handleListUsers(w, r, tok)
		case http.MethodPost:
			h.handleCreateUser(w, r, tok)
		default:
			methodNotAllowed(w, "GET, POST")
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.handleGetUser(w, r, tok, id)
	case http.MethodPut:
		h.handlePutUser(w, r, tok, id)
	case http.MethodPatch:
		h.handlePatchUser(w, r, tok, id)
	case http.MethodDelete:
		h.handleDeleteUser(w, r, tok, id)
	default:
		methodNotAllowed(w, "GET, PUT, PATCH, DELETE")
	}
}

func (h *Handler) dispatchGroups(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string, hasID bool) {
	if !hasID {
		switch r.Method {
		case http.MethodGet:
			h.handleListGroups(w, r, tok)
		case http.MethodPost:
			h.handleCreateGroup(w, r, tok)
		default:
			methodNotAllowed(w, "GET, POST")
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		h.handleGetGroup(w, r, tok, id)
	case http.MethodPut:
		h.handlePutGroup(w, r, tok, id)
	case http.MethodPatch:
		h.handlePatchGroup(w, r, tok, id)
	case http.MethodDelete:
		h.handleDeleteGroup(w, r, tok, id)
	default:
		methodNotAllowed(w, "GET, PUT, PATCH, DELETE")
	}
}

func bearerToken(header string) (string, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", false
	}
	parts := strings.Fields(header)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	if parts[1] == "" {
		return "", false
	}
	return parts[1], true
}

func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request) (*models.SCIMToken, bool) {
	raw, ok := bearerToken(r.Header.Get("Authorization"))
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, http.StatusUnauthorized, "", "missing or invalid bearer token")
		return nil, false
	}
	sum := sha256.Sum256([]byte(raw))
	hash := hex.EncodeToString(sum[:])
	tok, err := h.store.GetSCIMTokenByHash(r.Context(), hash)
	if err != nil || tok == nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid bearer token")
		return nil, false
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(tok.TokenHash)) != 1 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid bearer token")
		return nil, false
	}
	now := h.now().UTC()
	if tok.RevokedAt != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid bearer token")
		return nil, false
	}
	if tok.ExpiresAt != nil && !now.Before(tok.ExpiresAt.UTC()) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid bearer token")
		return nil, false
	}
	if strings.TrimSpace(tok.WorkspaceID) == "" {
		w.Header().Set("WWW-Authenticate", `Bearer realm="scim"`)
		writeSCIMError(w, http.StatusUnauthorized, "", "invalid bearer token")
		return nil, false
	}
	h.touchToken(tok, now)
	return tok, true
}

func (h *Handler) touchToken(tok *models.SCIMToken, now time.Time) {
	if tok == nil || tok.ID == "" || tok.WorkspaceID == "" || h.store == nil {
		return
	}
	if tok.LastUsedAt != nil && now.Sub(tok.LastUsedAt.UTC()) < touchThrottle {
		return
	}
	h.touchMu.Lock()
	if h.lastTouch == nil {
		h.lastTouch = make(map[string]time.Time)
	}
	if last, ok := h.lastTouch[tok.ID]; ok && now.Sub(last) < touchThrottle {
		h.touchMu.Unlock()
		return
	}
	h.lastTouch[tok.ID] = now
	h.touchMu.Unlock()
	ws := tok.WorkspaceID
	tokenID := tok.ID
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = h.store.TouchSCIMToken(ctx, ws, tokenID, now)
	}()
}

type supportedCapability struct {
	Supported bool `json:"supported"`
}

type bulkCapability struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

type filterCapability struct {
	Supported  bool `json:"supported"`
	MaxResults int  `json:"maxResults"`
}

type authenticationScheme struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`
	SpecURI     string `json:"specUri"`
	Primary     bool   `json:"primary"`
}

type serviceProviderConfig struct {
	Schemas               []string               `json:"schemas"`
	Patch                 supportedCapability    `json:"patch"`
	Bulk                  bulkCapability         `json:"bulk"`
	Filter                filterCapability       `json:"filter"`
	ChangePassword        supportedCapability    `json:"changePassword"`
	Sort                  supportedCapability    `json:"sort"`
	ETag                  supportedCapability    `json:"etag"`
	AuthenticationSchemes []authenticationScheme `json:"authenticationSchemes"`
}

func (h *Handler) handleServiceProviderConfig(w http.ResponseWriter, r *http.Request) {
	_ = r
	writeSCIMJSON(w, http.StatusOK, serviceProviderConfig{
		Schemas:        []string{serviceConfigURI},
		Patch:          supportedCapability{Supported: true},
		Bulk:           bulkCapability{Supported: false, MaxOperations: 0, MaxPayloadSize: 0},
		Filter:         filterCapability{Supported: true, MaxResults: 200},
		ChangePassword: supportedCapability{Supported: false},
		Sort:           supportedCapability{Supported: false},
		ETag:           supportedCapability{Supported: false},
		AuthenticationSchemes: []authenticationScheme{{
			Type:        "oauthbearertoken",
			Name:        "OAuth Bearer Token",
			Description: "Authentication scheme using the OAuth Bearer Token Standard",
			SpecURI:     "http://www.rfc-editor.org/info/rfc6750",
			Primary:     true,
		}},
	})
}

type scimMeta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location"`
}

type scimSchemaAttribute struct {
	Name          string                `json:"name"`
	Type          string                `json:"type"`
	MultiValued   bool                  `json:"multiValued"`
	Description   string                `json:"description,omitempty"`
	Required      bool                  `json:"required"`
	CaseExact     bool                  `json:"caseExact"`
	Mutability    string                `json:"mutability"`
	Returned      string                `json:"returned"`
	Uniqueness    string                `json:"uniqueness"`
	SubAttributes []scimSchemaAttribute `json:"subAttributes,omitempty"`
}

type scimSchema struct {
	Schemas     []string              `json:"schemas"`
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Description string                `json:"description"`
	Attributes  []scimSchemaAttribute `json:"attributes"`
	Meta        scimMeta              `json:"meta"`
}

type schemaExtension struct {
	Schema   string `json:"schema"`
	Required bool   `json:"required"`
}

type scimResourceType struct {
	Schemas          []string          `json:"schemas"`
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Endpoint         string            `json:"endpoint"`
	Description      string            `json:"description"`
	Schema           string            `json:"schema"`
	SchemaExtensions []schemaExtension `json:"schemaExtensions"`
	Meta             scimMeta          `json:"meta"`
}

func userSchema(base string) scimSchema {
	return scimSchema{
		Schemas:     []string{schemaResourceURI},
		ID:          userSchemaURI,
		Name:        "User",
		Description: "User Account",
		Attributes: []scimSchemaAttribute{
			{Name: "userName", Type: "string", Required: true, CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "server"},
			{Name: "externalId", Type: "string", CaseExact: true, Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
			{Name: "displayName", Type: "string", CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
			{Name: "active", Type: "boolean", Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
			{
				Name:        "emails",
				Type:        "complex",
				MultiValued: true,
				Mutability:  "readWrite",
				Returned:    "default",
				Uniqueness:  "none",
				SubAttributes: []scimSchemaAttribute{
					{Name: "value", Type: "string", CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
					{Name: "type", Type: "string", CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
					{Name: "primary", Type: "boolean", Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
				},
			},
		},
		Meta: scimMeta{ResourceType: "Schema", Location: base + "/scim/v2/Schemas/" + userSchemaURI},
	}
}

func groupSchema(base string) scimSchema {
	return scimSchema{
		Schemas:     []string{schemaResourceURI},
		ID:          groupSchemaURI,
		Name:        "Group",
		Description: "Group",
		Attributes: []scimSchemaAttribute{
			{Name: "displayName", Type: "string", Required: true, CaseExact: false, Mutability: "readWrite", Returned: "default", Uniqueness: "server"},
			{Name: "externalId", Type: "string", CaseExact: true, Mutability: "readWrite", Returned: "default", Uniqueness: "none"},
			{
				Name:        "members",
				Type:        "complex",
				MultiValued: true,
				Mutability:  "readWrite",
				Returned:    "default",
				Uniqueness:  "none",
				SubAttributes: []scimSchemaAttribute{
					{Name: "value", Type: "string", CaseExact: false, Mutability: "immutable", Returned: "default", Uniqueness: "none"},
					{Name: "$ref", Type: "reference", CaseExact: false, Mutability: "immutable", Returned: "default", Uniqueness: "none"},
					{Name: "display", Type: "string", CaseExact: false, Mutability: "readOnly", Returned: "default", Uniqueness: "none"},
				},
			},
		},
		Meta: scimMeta{ResourceType: "Schema", Location: base + "/scim/v2/Schemas/" + groupSchemaURI},
	}
}

func (h *Handler) scimSchemas(r *http.Request) []scimSchema {
	base := h.baseForRequest(r)
	return []scimSchema{userSchema(base), groupSchema(base)}
}

func (h *Handler) handleSchemas(w http.ResponseWriter, r *http.Request, id string, hasID bool) {
	schemas := h.scimSchemas(r)
	if !hasID {
		writeSCIMJSON(w, http.StatusOK, scimListResponse{
			Schemas:      []string{listResponseURI},
			TotalResults: len(schemas),
			ItemsPerPage: len(schemas),
			StartIndex:   1,
			Resources:    schemas,
		})
		return
	}
	for _, schema := range schemas {
		if schema.ID == id {
			writeSCIMJSON(w, http.StatusOK, schema)
			return
		}
	}
	writeSCIMError(w, http.StatusNotFound, "notFound", "schema not found")
}

func (h *Handler) resourceTypes(r *http.Request) []scimResourceType {
	base := h.baseForRequest(r)
	return []scimResourceType{
		{
			Schemas:          []string{resourceTypeSchemaURI},
			ID:               "User",
			Name:             "User",
			Endpoint:         "/Users",
			Description:      "User Account",
			Schema:           userSchemaURI,
			SchemaExtensions: []schemaExtension{},
			Meta:             scimMeta{ResourceType: "ResourceType", Location: base + "/scim/v2/ResourceTypes/User"},
		},
		{
			Schemas:          []string{resourceTypeSchemaURI},
			ID:               "Group",
			Name:             "Group",
			Endpoint:         "/Groups",
			Description:      "Group",
			Schema:           groupSchemaURI,
			SchemaExtensions: []schemaExtension{},
			Meta:             scimMeta{ResourceType: "ResourceType", Location: base + "/scim/v2/ResourceTypes/Group"},
		},
	}
}

func (h *Handler) handleResourceTypes(w http.ResponseWriter, r *http.Request, id string, hasID bool) {
	types := h.resourceTypes(r)
	if !hasID {
		writeSCIMJSON(w, http.StatusOK, scimListResponse{
			Schemas:      []string{listResponseURI},
			TotalResults: len(types),
			ItemsPerPage: len(types),
			StartIndex:   1,
			Resources:    types,
		})
		return
	}
	for _, rt := range types {
		if rt.ID == id {
			writeSCIMJSON(w, http.StatusOK, rt)
			return
		}
	}
	writeSCIMError(w, http.StatusNotFound, "notFound", "resource type not found")
}

type scimListResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	ItemsPerPage int      `json:"itemsPerPage"`
	StartIndex   int      `json:"startIndex"`
	Resources    any      `json:"Resources"`
}

type scimEmailResource struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type scimUserResource struct {
	Schemas     []string            `json:"schemas"`
	ID          string              `json:"id"`
	ExternalID  string              `json:"externalId,omitempty"`
	UserName    string              `json:"userName"`
	DisplayName string              `json:"displayName,omitempty"`
	Active      bool                `json:"active"`
	Emails      []scimEmailResource `json:"emails,omitempty"`
	Meta        scimMeta            `json:"meta"`
}

type scimMemberResource struct {
	Value string `json:"value"`
	Ref   string `json:"$ref,omitempty"`
}

type scimGroupResource struct {
	Schemas     []string             `json:"schemas"`
	ID          string               `json:"id"`
	ExternalID  string               `json:"externalId,omitempty"`
	DisplayName string               `json:"displayName"`
	Members     []scimMemberResource `json:"members"`
	Meta        scimMeta             `json:"meta"`
}

func formatSCIMTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func (h *Handler) userResource(r *http.Request, user models.SCIMUser) scimUserResource {
	base := h.baseForRequest(r)
	res := scimUserResource{
		Schemas:     []string{userSchemaURI},
		ID:          user.ID,
		ExternalID:  user.ExternalID,
		UserName:    user.UserName,
		DisplayName: user.DisplayName,
		Active:      user.Active,
		Meta: scimMeta{
			ResourceType: "User",
			Created:      formatSCIMTime(user.CreatedAt),
			LastModified: formatSCIMTime(user.UpdatedAt),
			Location:     base + "/scim/v2/Users/" + url.PathEscape(user.ID),
		},
	}
	if email := strings.TrimSpace(user.Email); email != "" {
		res.Emails = []scimEmailResource{{Value: email, Primary: true}}
	}
	return res
}

func (h *Handler) groupResource(r *http.Request, group models.SCIMGroup) scimGroupResource {
	base := h.baseForRequest(r)
	members := make([]scimMemberResource, 0, len(group.MemberIDs))
	for _, memberID := range group.MemberIDs {
		memberID = strings.TrimSpace(memberID)
		if memberID == "" {
			continue
		}
		members = append(members, scimMemberResource{
			Value: memberID,
			Ref:   base + "/scim/v2/Users/" + url.PathEscape(memberID),
		})
	}
	return scimGroupResource{
		Schemas:     []string{groupSchemaURI},
		ID:          group.ID,
		ExternalID:  group.ExternalID,
		DisplayName: group.DisplayName,
		Members:     members,
		Meta: scimMeta{
			ResourceType: "Group",
			Created:      formatSCIMTime(group.CreatedAt),
			LastModified: formatSCIMTime(group.UpdatedAt),
			Location:     base + "/scim/v2/Groups/" + url.PathEscape(group.ID),
		},
	}
}

func checkContentType(r *http.Request) *scimProblem {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return nil
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return newProblem(http.StatusUnsupportedMediaType, "", "unsupported media type")
	}
	mt = strings.ToLower(mt)
	if mt != scimContentType && mt != scimJSONContentType {
		return newProblem(http.StatusUnsupportedMediaType, "", "unsupported media type")
	}
	return nil
}

func readSCIMBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	if prob := checkContentType(r); prob != nil {
		writeProblem(w, prob)
		return nil, false
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	data, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeSCIMError(w, http.StatusRequestEntityTooLarge, "", "request body too large")
			return nil, false
		}
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "unable to read request body")
		return nil, false
	}
	return data, true
}

func decodeJSONObject(data []byte) (map[string]json.RawMessage, *scimProblem) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, newProblem(http.StatusBadRequest, "invalidSyntax", "request body is required")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, newProblem(http.StatusBadRequest, "invalidSyntax", "request body must be a JSON object")
	}
	return obj, nil
}

func isImmutablePath(lowerPath string) bool {
	first := lowerPath
	if idx := strings.IndexAny(first, ".["); idx >= 0 {
		first = first[:idx]
	}
	return first == "id" || first == "meta"
}

func checkImmutableKeys(obj map[string]json.RawMessage) *scimProblem {
	for key := range obj {
		if isImmutablePath(strings.ToLower(strings.TrimSpace(key))) {
			return newProblem(http.StatusBadRequest, "mutability", "immutable attribute cannot be modified")
		}
	}
	return nil
}

type scimEmailPayload struct {
	Value   string `json:"value"`
	Type    string `json:"type"`
	Primary bool   `json:"primary"`
}

type scimUserPayload struct {
	UserName    string             `json:"userName"`
	ExternalID  string             `json:"externalId"`
	DisplayName string             `json:"displayName"`
	Active      *bool              `json:"active"`
	Emails      []scimEmailPayload `json:"emails"`
}

type scimMemberPayload struct {
	Value string `json:"value"`
}

type scimGroupPayload struct {
	DisplayName string              `json:"displayName"`
	ExternalID  string              `json:"externalId"`
	Members     []scimMemberPayload `json:"members"`
}

type userState struct {
	UserName    string
	ExternalID  string
	DisplayName string
	Email       string
	Active      bool

	userNameSet    bool
	externalIDSet  bool
	displayNameSet bool
	emailSet       bool
	activeSet      bool
}

type groupState struct {
	DisplayName string
	ExternalID  string
	MemberIDs   []string

	displayNameSet bool
	externalIDSet  bool
	membersTouched bool
	replaceMembers bool
}

func extractPrimaryEmail(emails []scimEmailPayload) string {
	for _, email := range emails {
		if email.Primary && strings.TrimSpace(email.Value) != "" {
			return strings.TrimSpace(email.Value)
		}
	}
	for _, email := range emails {
		if strings.TrimSpace(email.Value) != "" {
			return strings.TrimSpace(email.Value)
		}
	}
	return ""
}

func parsePagination(q url.Values) (startIndex int, limit int, prob *scimProblem) {
	startIndex = 1
	limit = 100
	if raw := strings.TrimSpace(q.Get("startIndex")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			return 0, 0, newProblem(http.StatusBadRequest, "invalidValue", "startIndex must be an integer")
		}
		startIndex = value
		if startIndex < 1 {
			startIndex = 1
		}
	}
	if raw := strings.TrimSpace(q.Get("count")); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil {
			return 0, 0, newProblem(http.StatusBadRequest, "invalidValue", "count must be an integer")
		}
		limit = value
		if limit < 0 {
			limit = 0
		}
		if limit > 200 {
			limit = 200
		}
	}
	return startIndex, limit, nil
}

func filterProblem(err error) *scimProblem {
	var fe *FilterError
	if errors.As(err, &fe) {
		return newProblem(http.StatusBadRequest, "invalidFilter", fe.Error())
	}
	return newProblem(http.StatusBadRequest, "invalidFilter", "invalid filter")
}

func (h *Handler) handleListUsers(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken) {
	filter, err := ParseUserFilter(r.URL.Query().Get("filter"))
	if err != nil {
		writeProblem(w, filterProblem(err))
		return
	}
	startIndex, limit, prob := parsePagination(r.URL.Query())
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	filter.Offset = startIndex - 1
	filter.Limit = limit
	filter.HasLimit = true
	users, total, err := h.store.ListSCIMUsers(r.Context(), tok.WorkspaceID, filter)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resources := make([]scimUserResource, 0, len(users))
	if limit > 0 {
		for _, user := range users {
			if user.DeletedAt != nil {
				continue
			}
			resources = append(resources, h.userResource(r, user))
		}
	}
	writeSCIMJSON(w, http.StatusOK, scimListResponse{
		Schemas:      []string{listResponseURI},
		TotalResults: total,
		ItemsPerPage: len(resources),
		StartIndex:   startIndex,
		Resources:    resources,
	})
}

func (h *Handler) handleCreateUser(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken) {
	data, ok := readSCIMBody(w, r)
	if !ok {
		return
	}
	obj, prob := decodeJSONObject(data)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	if prob := checkImmutableKeys(obj); prob != nil {
		writeProblem(w, prob)
		return
	}
	var payload scimUserPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed user payload")
		return
	}
	userName := strings.TrimSpace(payload.UserName)
	if userName == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	state := userState{
		UserName:    userName,
		ExternalID:  strings.TrimSpace(payload.ExternalID),
		DisplayName: strings.TrimSpace(payload.DisplayName),
		Email:       extractPrimaryEmail(payload.Emails),
		Active:      true,
	}
	if payload.Active != nil {
		state.Active = *payload.Active
	}
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	params := store.SCIMUserUpsertParams{
		WorkspaceID: tok.WorkspaceID,
		SCIMUserID:  id.New("scu"),
		ExternalID:  state.ExternalID,
		UserName:    state.UserName,
		Email:       state.Email,
		DisplayName: state.DisplayName,
		Active:      state.Active,
		RoleName:    models.SystemRoleMember,
		IsCreate:    true,
		Now:         now,
		BuildAudit:  scimUserAuditBuilder(tok, tok.WorkspaceID, "scim.user.create", "created SCIM user", &captured),
	}
	result, err := h.store.ProvisionOrUpdateSCIMUserAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	h.deliverAudit(r.Context(), captured, result.AuditResult)
	res := h.userResource(r, result.User)
	w.Header().Set("Location", res.Meta.Location)
	writeSCIMJSON(w, http.StatusCreated, res)
}

func (h *Handler) handleGetUser(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	user, err := h.store.GetSCIMUser(r.Context(), tok.WorkspaceID, id)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if user == nil || user.DeletedAt != nil || (user.WorkspaceID != "" && user.WorkspaceID != tok.WorkspaceID) {
		writeSCIMError(w, http.StatusNotFound, "notFound", "user not found")
		return
	}
	writeSCIMJSON(w, http.StatusOK, h.userResource(r, *user))
}

func (h *Handler) loadUser(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) (*models.SCIMUser, bool) {
	user, err := h.store.GetSCIMUser(r.Context(), tok.WorkspaceID, id)
	if err != nil {
		writeStoreError(w, err)
		return nil, false
	}
	if user == nil || user.DeletedAt != nil || (user.WorkspaceID != "" && user.WorkspaceID != tok.WorkspaceID) {
		writeSCIMError(w, http.StatusNotFound, "notFound", "user not found")
		return nil, false
	}
	return user, true
}

func (h *Handler) handlePutUser(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	existing, ok := h.loadUser(w, r, tok, id)
	if !ok {
		return
	}
	data, ok := readSCIMBody(w, r)
	if !ok {
		return
	}
	obj, prob := decodeJSONObject(data)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	if prob := checkImmutableKeys(obj); prob != nil {
		writeProblem(w, prob)
		return
	}
	var payload scimUserPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed user payload")
		return
	}
	userName := strings.TrimSpace(payload.UserName)
	if userName == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	state := userState{
		UserName:    userName,
		ExternalID:  strings.TrimSpace(payload.ExternalID),
		DisplayName: strings.TrimSpace(payload.DisplayName),
		Email:       extractPrimaryEmail(payload.Emails),
	}
	if payload.Active != nil {
		state.Active = *payload.Active
	}
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	expected := existing.UpdatedAt
	params := store.SCIMUserUpsertParams{
		WorkspaceID:       tok.WorkspaceID,
		SCIMUserID:        existing.ID,
		UserID:            existing.UserID,
		ExternalID:        state.ExternalID,
		UserName:          state.UserName,
		Email:             state.Email,
		DisplayName:       state.DisplayName,
		Active:            state.Active,
		ActiveSet:         payload.Active,
		ExpectedUpdatedAt: &expected,
		IsCreate:          false,
		Now:               now,
		BuildAudit:        scimUserAuditBuilder(tok, tok.WorkspaceID, "scim.user.update", "updated SCIM user", &captured),
	}
	result, err := h.store.ProvisionOrUpdateSCIMUserAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	h.deliverAudit(r.Context(), captured, result.AuditResult)
	writeSCIMJSON(w, http.StatusOK, h.userResource(r, result.User))
}

type patchOperation struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type patchRequest struct {
	Schemas    []string         `json:"schemas"`
	Operations []patchOperation `json:"Operations"`
}

func hasSchema(schemas []string, want string) bool {
	for _, schema := range schemas {
		if schema == want {
			return true
		}
	}
	return false
}

func decodePatchRequest(data []byte) (*patchRequest, *scimProblem) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, newProblem(http.StatusBadRequest, "invalidSyntax", "request body is required")
	}
	var req patchRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return nil, newProblem(http.StatusBadRequest, "invalidSyntax", "malformed patch request")
	}
	if !hasSchema(req.Schemas, patchOpURI) {
		return nil, newProblem(http.StatusBadRequest, "invalidSyntax", "patch schema is required")
	}
	if len(req.Operations) == 0 {
		return nil, newProblem(http.StatusBadRequest, "invalidValue", "operations are required")
	}
	if len(req.Operations) > maxPatchOperations {
		return nil, newProblem(http.StatusBadRequest, "invalidValue", "too many patch operations")
	}
	return &req, nil
}

func (h *Handler) handlePatchUser(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	existing, ok := h.loadUser(w, r, tok, id)
	if !ok {
		return
	}
	data, ok := readSCIMBody(w, r)
	if !ok {
		return
	}
	req, prob := decodePatchRequest(data)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	state := userState{
		UserName:    existing.UserName,
		ExternalID:  existing.ExternalID,
		DisplayName: existing.DisplayName,
		Email:       existing.Email,
		Active:      existing.Active,
	}
	for _, op := range req.Operations {
		if prob := applyUserPatchOp(&state, op); prob != nil {
			writeProblem(w, prob)
			return
		}
	}
	if strings.TrimSpace(state.UserName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "userName is required")
		return
	}
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	expected := existing.UpdatedAt
	params := store.SCIMUserUpsertParams{
		WorkspaceID:       tok.WorkspaceID,
		SCIMUserID:        existing.ID,
		IsCreate:          false,
		IsPatch:           true,
		ExpectedUpdatedAt: &expected,
		Now:               now,
		BuildAudit:        scimUserAuditBuilder(tok, tok.WorkspaceID, "scim.user.update", "updated SCIM user", &captured),
	}
	if state.activeSet {
		value := state.Active
		params.ActiveSet = &value
	}
	if state.userNameSet {
		value := state.UserName
		params.UserNameSet = &value
	}
	if state.externalIDSet {
		value := state.ExternalID
		params.ExternalIDSet = &value
	}
	if state.emailSet {
		value := state.Email
		params.EmailSet = &value
	}
	if state.displayNameSet {
		value := state.DisplayName
		params.DisplayNameSet = &value
	}
	result, err := h.store.ProvisionOrUpdateSCIMUserAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	h.deliverAudit(r.Context(), captured, result.AuditResult)
	writeSCIMJSON(w, http.StatusOK, h.userResource(r, result.User))
}

func decodePatchString(raw json.RawMessage, allowNull bool) (string, bool, *scimProblem) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		if allowNull {
			return "", true, nil
		}
		return "", false, newProblem(http.StatusBadRequest, "invalidValue", "string value is required")
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return "", false, newProblem(http.StatusBadRequest, "invalidValue", "string value is required")
	}
	return value, true, nil
}

func decodePatchBool(raw json.RawMessage) (bool, *scimProblem) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, newProblem(http.StatusBadRequest, "invalidValue", "boolean value is required")
	}
	var value bool
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return false, newProblem(http.StatusBadRequest, "invalidValue", "boolean value is required")
	}
	return value, nil
}

func parseEmailPatchValue(raw json.RawMessage) (string, bool, *scimProblem) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", true, nil
	}
	switch trimmed[0] {
	case '"':
		var value string
		if err := json.Unmarshal(trimmed, &value); err != nil {
			return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
		}
		return strings.TrimSpace(value), true, nil
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
			return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
		}
		var valueRaw json.RawMessage
		for key, rawValue := range obj {
			if strings.EqualFold(key, "value") {
				valueRaw = rawValue
				break
			}
		}
		if len(valueRaw) == 0 {
			return "", false, newProblem(http.StatusBadRequest, "invalidValue", "email value is required")
		}
		value, _, prob := decodePatchString(valueRaw, false)
		if prob != nil {
			return "", false, prob
		}
		return strings.TrimSpace(value), true, nil
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
		}
		if len(items) == 0 {
			return "", true, nil
		}
		first := ""
		primary := ""
		for _, item := range items {
			item = bytes.TrimSpace(item)
			if len(item) == 0 {
				continue
			}
			switch item[0] {
			case '"':
				var value string
				if err := json.Unmarshal(item, &value); err != nil {
					return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
				}
				value = strings.TrimSpace(value)
				if first == "" && value != "" {
					first = value
				}
			case '{':
				var entry struct {
					Value   string `json:"value"`
					Primary bool   `json:"primary"`
				}
				if err := json.Unmarshal(item, &entry); err != nil {
					return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
				}
				value := strings.TrimSpace(entry.Value)
				if value == "" {
					continue
				}
				if first == "" {
					first = value
				}
				if entry.Primary && primary == "" {
					primary = value
				}
			default:
				return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
			}
		}
		if primary != "" {
			return primary, true, nil
		}
		return first, true, nil
	default:
		return "", false, newProblem(http.StatusBadRequest, "invalidValue", "invalid email value")
	}
}

func applyUserPatchOp(state *userState, op patchOperation) *scimProblem {
	opName := strings.ToLower(strings.TrimSpace(op.Op))
	if opName != "add" && opName != "replace" && opName != "remove" {
		return newProblem(http.StatusBadRequest, "invalidSyntax", "unsupported patch operation")
	}
	path := strings.TrimSpace(op.Path)
	if path == "" {
		if opName == "remove" {
			return newProblem(http.StatusBadRequest, "invalidPath", "path is required for remove")
		}
		return applyUserPatchMap(state, opName, op.Value)
	}
	lowerPath := strings.ToLower(path)
	if isImmutablePath(lowerPath) {
		return newProblem(http.StatusBadRequest, "mutability", "immutable attribute cannot be modified")
	}
	return applyUserPatchPath(state, opName, lowerPath, op.Value)
}

func applyUserPatchMap(state *userState, opName string, raw json.RawMessage) *scimProblem {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return newProblem(http.StatusBadRequest, "invalidValue", "patch value is required")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return newProblem(http.StatusBadRequest, "invalidValue", "patch value must be an object")
	}
	if prob := checkImmutableKeys(obj); prob != nil {
		return prob
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower == "" {
			return newProblem(http.StatusBadRequest, "invalidPath", "patch path is required")
		}
		if isImmutablePath(lower) {
			return newProblem(http.StatusBadRequest, "mutability", "immutable attribute cannot be modified")
		}
		if prob := applyUserPatchPath(state, opName, lower, obj[key]); prob != nil {
			return prob
		}
	}
	return nil
}

func isEmailPath(lowerPath string) bool {
	if lowerPath == "emails" || lowerPath == "emails.value" {
		return true
	}
	return strings.HasPrefix(lowerPath, "emails[")
}

func parseEmailFilterPath(path string) *scimProblem {
	if !strings.HasPrefix(path, "emails[") {
		return nil
	}
	inQuotes := false
	escaped := false
	closeIdx := -1
	for i := len("emails["); i < len(path); i++ {
		c := path[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			inQuotes = true
			continue
		}
		if c == ']' {
			closeIdx = i
			break
		}
	}
	if closeIdx < 0 {
		return newProblem(http.StatusBadRequest, "invalidPath", "malformed emails filter path")
	}
	suffix := strings.ToLower(strings.TrimSpace(path[closeIdx+1:]))
	if suffix != "" && suffix != ".value" {
		return newProblem(http.StatusBadRequest, "invalidPath", "malformed emails filter path")
	}
	inner := strings.TrimSpace(path[len("emails["):closeIdx])
	i := 0
	for i < len(inner) && !isFilterSpace(inner[i]) {
		i++
	}
	attr := strings.ToLower(inner[:i])
	if attr != "type" && attr != "primary" {
		return newProblem(http.StatusBadRequest, "invalidPath", "unsupported emails filter attribute")
	}
	i = skipFilterSpace(inner, i)
	opStart := i
	for i < len(inner) && !isFilterSpace(inner[i]) {
		i++
	}
	if strings.ToLower(inner[opStart:i]) != "eq" {
		return newProblem(http.StatusBadRequest, "invalidPath", "unsupported emails filter operator")
	}
	i = skipFilterSpace(inner, i)
	switch attr {
	case "type":
		if i >= len(inner) || inner[i] != '"' {
			return newProblem(http.StatusBadRequest, "invalidPath", "email type must be a quoted string")
		}
		value, next, err := readQuotedString(inner, i)
		if err != nil || strings.TrimSpace(inner[next:]) != "" {
			return newProblem(http.StatusBadRequest, "invalidPath", "malformed emails filter path")
		}
		if !strings.EqualFold(strings.TrimSpace(value), "work") {
			return newProblem(http.StatusBadRequest, "invalidPath", "emails filter does not match")
		}
		return nil
	default:
		literal := strings.ToLower(strings.TrimSpace(inner[i:]))
		if literal != "true" {
			return newProblem(http.StatusBadRequest, "invalidPath", "emails filter does not match")
		}
		return nil
	}
}

func applyUserPatchPath(state *userState, opName, lowerPath string, raw json.RawMessage) *scimProblem {
	switch {
	case lowerPath == "username":
		if opName == "remove" {
			return newProblem(http.StatusBadRequest, "invalidValue", "userName is required")
		}
		value, _, prob := decodePatchString(raw, false)
		if prob != nil {
			return prob
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return newProblem(http.StatusBadRequest, "invalidValue", "userName is required")
		}
		state.UserName = value
		state.userNameSet = true
		return nil
	case lowerPath == "externalid":
		if opName == "remove" {
			state.ExternalID = ""
			state.externalIDSet = true
			return nil
		}
		value, _, prob := decodePatchString(raw, true)
		if prob != nil {
			return prob
		}
		state.ExternalID = strings.TrimSpace(value)
		state.externalIDSet = true
		return nil
	case lowerPath == "displayname":
		if opName == "remove" {
			state.DisplayName = ""
			state.displayNameSet = true
			return nil
		}
		value, _, prob := decodePatchString(raw, true)
		if prob != nil {
			return prob
		}
		state.DisplayName = strings.TrimSpace(value)
		state.displayNameSet = true
		return nil
	case lowerPath == "active":
		if opName == "remove" {
			return newProblem(http.StatusBadRequest, "invalidValue", "active cannot be removed")
		}
		value, prob := decodePatchBool(raw)
		if prob != nil {
			return prob
		}
		state.Active = value
		state.activeSet = true
		return nil
	case isEmailPath(lowerPath):
		if prob := parseEmailFilterPath(lowerPath); prob != nil {
			return prob
		}
		if opName == "remove" {
			state.Email = ""
			state.emailSet = true
			return nil
		}
		value, present, prob := parseEmailPatchValue(raw)
		if prob != nil {
			return prob
		}
		if present {
			if opName == "replace" {
				state.Email = value
				state.emailSet = true
			} else if value != "" {
				state.Email = value
				state.emailSet = true
			}
		}
		return nil
	default:
		return newProblem(http.StatusBadRequest, "invalidPath", "unsupported patch path")
	}
}

func scimAuditActor(tok *models.SCIMToken) string {
	if tok == nil {
		return "scim"
	}
	if name := strings.TrimSpace(tok.Name); name != "" {
		return "scim:" + name
	}
	return "scim"
}

func scimBaseAuditEvent(tok *models.SCIMToken, workspaceID, action, resourceType, resourceID, outcome, message string, now time.Time) models.SecurityLogEvent {
	tokenID := ""
	if tok != nil {
		tokenID = tok.ID
	}
	fields := map[string]string{
		"actor_type":    "scim",
		"actor_id":      tokenID,
		"transport":     "scim",
		"resource_type": resourceType,
		"resource_id":   resourceID,
		"outcome":       outcome,
		"workspace_id":  workspaceID,
	}
	return models.SecurityLogEvent{
		ID:          id.New("aud"),
		WorkspaceID: workspaceID,
		Hostname:    "server",
		Timestamp:   now.UTC(),
		Source:      "audit",
		Category:    action,
		Severity:    models.SeverityInfo,
		Actor:       scimAuditActor(tok),
		Process:     "scim",
		Message:     message,
		Fields:      fields,
	}
}

func prepareCapturedAudit(event models.SecurityLogEvent, now time.Time, captured *models.SecurityLogEvent) (store.GovernanceAuditAppendParams, error) {
	norm, params, err := audit.PrepareGovernanceAuditEvent(event, now, audit.DefaultLeaseDuration)
	if err != nil {
		return store.GovernanceAuditAppendParams{}, err
	}
	if captured != nil {
		*captured = norm
	}
	params.Now = now
	return params, nil
}

func scimUserAuditBuilder(tok *models.SCIMToken, workspaceID, action, message string, captured *models.SecurityLogEvent) func(models.SCIMUser, models.CredentialRevocationSummary, time.Time) (store.GovernanceAuditAppendParams, error) {
	return func(user models.SCIMUser, revocation models.CredentialRevocationSummary, now time.Time) (store.GovernanceAuditAppendParams, error) {
		event := scimBaseAuditEvent(tok, workspaceID, action, "User", user.ID, "success", message, now)
		event.Fields["scim_user_id"] = user.ID
		event.Fields["user_id"] = user.UserID
		event.Fields["user_name"] = user.UserName
		if user.Email != "" {
			event.Fields["email"] = user.Email
		}
		if user.ExternalID != "" {
			event.Fields["external_id"] = user.ExternalID
		}
		event.Fields["active"] = strconv.FormatBool(user.Active)
		event.Fields["sessions_revoked"] = strconv.FormatInt(revocation.SessionsRevoked, 10)
		event.Fields["oauth_tokens_revoked"] = strconv.FormatInt(revocation.OAuthTokensRevoked, 10)
		event.Fields["oauth_codes_revoked"] = strconv.FormatInt(revocation.OAuthCodesRevoked, 10)
		event.Fields["api_keys_revoked"] = strconv.FormatInt(revocation.APIKeysRevoked, 10)
		return prepareCapturedAudit(event, now, captured)
	}
}

func scimGroupAuditBuilder(tok *models.SCIMToken, workspaceID, action, message string, captured *models.SecurityLogEvent) func(models.SCIMGroup, map[string]models.CredentialRevocationSummary, time.Time) (store.GovernanceAuditAppendParams, error) {
	return func(group models.SCIMGroup, revocations map[string]models.CredentialRevocationSummary, now time.Time) (store.GovernanceAuditAppendParams, error) {
		event := scimBaseAuditEvent(tok, workspaceID, action, "Group", group.ID, "success", message, now)
		event.Fields["scim_group_id"] = group.ID
		event.Fields["display_name"] = group.DisplayName
		if group.ExternalID != "" {
			event.Fields["external_id"] = group.ExternalID
		}
		event.Fields["member_count"] = strconv.Itoa(len(group.MemberIDs))
		event.Fields["revoked_users"] = strconv.Itoa(len(revocations))
		return prepareCapturedAudit(event, now, captured)
	}
}

func (h *Handler) deliverAudit(ctx context.Context, event models.SecurityLogEvent, result *store.GovernanceAuditAppendResult) {
	if h.audit == nil || result == nil || event.ID == "" {
		return
	}
	_, _ = h.audit.DeliverRecorded(ctx, event, result)
}

func (h *Handler) handleDeleteUser(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	params := store.SCIMUserDeleteParams{
		WorkspaceID: tok.WorkspaceID,
		SCIMUserID:  id,
		Now:         now,
		BuildAudit:  scimUserAuditBuilder(tok, tok.WorkspaceID, "scim.user.delete", "deleted SCIM user", &captured),
	}
	result, err := h.store.DeleteSCIMUserAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result != nil {
		h.deliverAudit(r.Context(), captured, result.AuditResult)
	}
	writeSCIMJSON(w, http.StatusNoContent, nil)
}

func uniqueMemberIDs(ids []string) []string {
	out := make([]string, 0, len(ids))
	seen := make(map[string]struct{}, len(ids))
	for _, memberID := range ids {
		memberID = strings.TrimSpace(memberID)
		if memberID == "" {
			continue
		}
		if _, ok := seen[memberID]; ok {
			continue
		}
		seen[memberID] = struct{}{}
		out = append(out, memberID)
	}
	return out
}

func containsMember(ids []string, target string) bool {
	for _, memberID := range ids {
		if memberID == target {
			return true
		}
	}
	return false
}

func appendMemberIDs(ids []string, additions []string) []string {
	out := make([]string, len(ids))
	copy(out, ids)
	return uniqueMemberIDs(append(out, additions...))
}

func removeMemberIDs(ids []string, removals []string) []string {
	remove := make(map[string]struct{}, len(removals))
	for _, memberID := range removals {
		remove[memberID] = struct{}{}
	}
	out := make([]string, 0, len(ids))
	for _, memberID := range ids {
		if _, ok := remove[memberID]; ok {
			continue
		}
		out = append(out, memberID)
	}
	return out
}

func parseMemberPayloads(members []scimMemberPayload) ([]string, *scimProblem) {
	ids := make([]string, 0, len(members))
	for _, member := range members {
		value := strings.TrimSpace(member.Value)
		if value == "" {
			return nil, newProblem(http.StatusBadRequest, "invalidValue", "member value is required")
		}
		ids = append(ids, value)
	}
	return uniqueMemberIDs(ids), nil
}

func parseMemberPatchValue(raw json.RawMessage) ([]string, bool, *scimProblem) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, false, nil
	}
	switch trimmed[0] {
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(trimmed, &items); err != nil {
			return nil, false, newProblem(http.StatusBadRequest, "invalidValue", "invalid members value")
		}
		ids := make([]string, 0, len(items))
		for _, item := range items {
			id, prob := parseSingleMemberPatchValue(item)
			if prob != nil {
				return nil, false, prob
			}
			ids = append(ids, id)
		}
		return uniqueMemberIDs(ids), true, nil
	case '{', '"':
		id, prob := parseSingleMemberPatchValue(trimmed)
		if prob != nil {
			return nil, false, prob
		}
		return []string{id}, true, nil
	default:
		return nil, false, newProblem(http.StatusBadRequest, "invalidValue", "invalid members value")
	}
}

func parseSingleMemberPatchValue(raw json.RawMessage) (string, *scimProblem) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", newProblem(http.StatusBadRequest, "invalidValue", "member value is required")
	}
	switch trimmed[0] {
	case '"':
		var value string
		if err := json.Unmarshal(trimmed, &value); err != nil {
			return "", newProblem(http.StatusBadRequest, "invalidValue", "invalid member value")
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return "", newProblem(http.StatusBadRequest, "invalidValue", "member value is required")
		}
		return value, nil
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
			return "", newProblem(http.StatusBadRequest, "invalidValue", "invalid member value")
		}
		var valueRaw json.RawMessage
		for key, rawValue := range obj {
			if strings.EqualFold(key, "value") {
				valueRaw = rawValue
				break
			}
		}
		if len(valueRaw) == 0 {
			return "", newProblem(http.StatusBadRequest, "invalidValue", "member value is required")
		}
		var value string
		if err := json.Unmarshal(valueRaw, &value); err != nil {
			return "", newProblem(http.StatusBadRequest, "invalidValue", "invalid member value")
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return "", newProblem(http.StatusBadRequest, "invalidValue", "member value is required")
		}
		return value, nil
	default:
		return "", newProblem(http.StatusBadRequest, "invalidValue", "invalid member value")
	}
}

func parseMemberFilterPath(path string) (string, bool, *scimProblem) {
	lower := strings.ToLower(path)
	if !strings.HasPrefix(lower, "members[") {
		return "", false, nil
	}
	inQuotes := false
	escaped := false
	closeIdx := -1
	for i := len("members["); i < len(path); i++ {
		c := path[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == '"' {
				inQuotes = false
			}
			continue
		}
		if c == '"' {
			inQuotes = true
			continue
		}
		if c == ']' {
			closeIdx = i
			break
		}
	}
	if closeIdx < 0 {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "malformed members filter path")
	}
	suffix := strings.ToLower(strings.TrimSpace(path[closeIdx+1:]))
	if suffix != "" && suffix != ".value" {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "malformed members filter path")
	}
	inner := strings.TrimSpace(path[len("members["):closeIdx])
	i := 0
	for i < len(inner) && !isFilterSpace(inner[i]) {
		i++
	}
	attr := inner[:i]
	if !strings.EqualFold(attr, "value") {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "unsupported members filter attribute")
	}
	i = skipFilterSpace(inner, i)
	opStart := i
	for i < len(inner) && !isFilterSpace(inner[i]) {
		i++
	}
	op := strings.ToLower(inner[opStart:i])
	if op != "eq" {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "unsupported members filter operator")
	}
	i = skipFilterSpace(inner, i)
	if i >= len(inner) || inner[i] != '"' {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "member value must be a quoted string")
	}
	value, next, err := readQuotedString(inner, i)
	if err != nil {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "malformed members filter value")
	}
	if strings.TrimSpace(inner[next:]) != "" {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "malformed members filter path")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false, newProblem(http.StatusBadRequest, "invalidPath", "member value is required")
	}
	return value, true, nil
}

func (h *Handler) handleListGroups(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken) {
	filter, err := ParseGroupFilter(r.URL.Query().Get("filter"))
	if err != nil {
		writeProblem(w, filterProblem(err))
		return
	}
	startIndex, limit, prob := parsePagination(r.URL.Query())
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	filter.Offset = startIndex - 1
	filter.Limit = limit
	filter.HasLimit = true
	groups, total, err := h.store.ListSCIMGroups(r.Context(), tok.WorkspaceID, filter)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	resources := make([]scimGroupResource, 0, len(groups))
	if limit > 0 {
		for _, group := range groups {
			resources = append(resources, h.groupResource(r, group))
		}
	}
	writeSCIMJSON(w, http.StatusOK, scimListResponse{
		Schemas:      []string{listResponseURI},
		TotalResults: total,
		ItemsPerPage: len(resources),
		StartIndex:   startIndex,
		Resources:    resources,
	})
}

func (h *Handler) handleCreateGroup(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken) {
	data, ok := readSCIMBody(w, r)
	if !ok {
		return
	}
	obj, prob := decodeJSONObject(data)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	if prob := checkImmutableKeys(obj); prob != nil {
		writeProblem(w, prob)
		return
	}
	var payload scimGroupPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed group payload")
		return
	}
	displayName := strings.TrimSpace(payload.DisplayName)
	if displayName == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	memberIDs, prob := parseMemberPayloads(payload.Members)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	params := store.SCIMGroupUpsertParams{
		WorkspaceID:    tok.WorkspaceID,
		SCIMGroupID:    id.New("scg"),
		ExternalID:     strings.TrimSpace(payload.ExternalID),
		DisplayName:    displayName,
		IsCreate:       true,
		ReplaceMembers: true,
		MemberIDs:      memberIDs,
		Now:            now,
		BuildAudit:     scimGroupAuditBuilder(tok, tok.WorkspaceID, "scim.group.create", "created SCIM group", &captured),
	}
	result, err := h.store.UpsertSCIMGroupAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	h.deliverAudit(r.Context(), captured, result.AuditResult)
	res := h.groupResource(r, result.Group)
	w.Header().Set("Location", res.Meta.Location)
	writeSCIMJSON(w, http.StatusCreated, res)
}

func (h *Handler) loadGroup(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) (*models.SCIMGroup, bool) {
	group, err := h.store.GetSCIMGroup(r.Context(), tok.WorkspaceID, id)
	if err != nil {
		writeStoreError(w, err)
		return nil, false
	}
	if group == nil || (group.WorkspaceID != "" && group.WorkspaceID != tok.WorkspaceID) {
		writeSCIMError(w, http.StatusNotFound, "notFound", "group not found")
		return nil, false
	}
	return group, true
}

func (h *Handler) handleGetGroup(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	group, ok := h.loadGroup(w, r, tok, id)
	if !ok {
		return
	}
	writeSCIMJSON(w, http.StatusOK, h.groupResource(r, *group))
}

func (h *Handler) handlePutGroup(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	existing, ok := h.loadGroup(w, r, tok, id)
	if !ok {
		return
	}
	data, ok := readSCIMBody(w, r)
	if !ok {
		return
	}
	obj, prob := decodeJSONObject(data)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	if prob := checkImmutableKeys(obj); prob != nil {
		writeProblem(w, prob)
		return
	}
	var payload scimGroupPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		writeSCIMError(w, http.StatusBadRequest, "invalidSyntax", "malformed group payload")
		return
	}
	displayName := strings.TrimSpace(payload.DisplayName)
	if displayName == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	memberIDs, prob := parseMemberPayloads(payload.Members)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	expected := existing.UpdatedAt
	params := store.SCIMGroupUpsertParams{
		WorkspaceID:       tok.WorkspaceID,
		SCIMGroupID:       existing.ID,
		ExternalID:        strings.TrimSpace(payload.ExternalID),
		DisplayName:       displayName,
		IsCreate:          false,
		ReplaceMembers:    true,
		MemberIDs:         memberIDs,
		ExpectedUpdatedAt: &expected,
		Now:               now,
		BuildAudit:        scimGroupAuditBuilder(tok, tok.WorkspaceID, "scim.group.update", "updated SCIM group", &captured),
	}
	result, err := h.store.UpsertSCIMGroupAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	h.deliverAudit(r.Context(), captured, result.AuditResult)
	writeSCIMJSON(w, http.StatusOK, h.groupResource(r, result.Group))
}

func (h *Handler) handlePatchGroup(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	existing, ok := h.loadGroup(w, r, tok, id)
	if !ok {
		return
	}
	data, ok := readSCIMBody(w, r)
	if !ok {
		return
	}
	req, prob := decodePatchRequest(data)
	if prob != nil {
		writeProblem(w, prob)
		return
	}
	state := groupState{
		DisplayName: existing.DisplayName,
		ExternalID:  existing.ExternalID,
		MemberIDs:   uniqueMemberIDs(existing.MemberIDs),
	}
	for _, op := range req.Operations {
		if prob := applyGroupPatchOp(&state, op); prob != nil {
			writeProblem(w, prob)
			return
		}
	}
	if strings.TrimSpace(state.DisplayName) == "" {
		writeSCIMError(w, http.StatusBadRequest, "invalidValue", "displayName is required")
		return
	}
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	expected := existing.UpdatedAt
	params := store.SCIMGroupUpsertParams{
		WorkspaceID:       tok.WorkspaceID,
		SCIMGroupID:       existing.ID,
		IsCreate:          false,
		IsPatch:           true,
		ExpectedUpdatedAt: &expected,
		Now:               now,
		BuildAudit:        scimGroupAuditBuilder(tok, tok.WorkspaceID, "scim.group.update", "updated SCIM group", &captured),
	}
	if state.displayNameSet {
		value := state.DisplayName
		params.DisplayNameSet = &value
	}
	if state.externalIDSet {
		value := state.ExternalID
		params.ExternalIDSet = &value
	}
	if state.membersTouched {
		finalMembers := uniqueMemberIDs(state.MemberIDs)
		if state.replaceMembers {
			params.ReplaceMembers = true
			params.MemberIDs = finalMembers
		} else {
			params.AddMemberIDs, params.RemoveMemberIDs = diffMemberIDs(uniqueMemberIDs(existing.MemberIDs), finalMembers)
		}
	}
	result, err := h.store.UpsertSCIMGroupAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result == nil {
		writeSCIMError(w, http.StatusInternalServerError, "", "internal server error")
		return
	}
	h.deliverAudit(r.Context(), captured, result.AuditResult)
	writeSCIMJSON(w, http.StatusOK, h.groupResource(r, result.Group))
}

func diffMemberIDs(oldIDs, newIDs []string) (added, removed []string) {
	oldSet := make(map[string]struct{}, len(oldIDs))
	newSet := make(map[string]struct{}, len(newIDs))
	for _, memberID := range oldIDs {
		oldSet[memberID] = struct{}{}
	}
	for _, memberID := range newIDs {
		newSet[memberID] = struct{}{}
	}
	for _, memberID := range newIDs {
		if _, ok := oldSet[memberID]; !ok {
			added = append(added, memberID)
		}
	}
	for _, memberID := range oldIDs {
		if _, ok := newSet[memberID]; !ok {
			removed = append(removed, memberID)
		}
	}
	return added, removed
}

func applyGroupPatchOp(state *groupState, op patchOperation) *scimProblem {
	opName := strings.ToLower(strings.TrimSpace(op.Op))
	if opName != "add" && opName != "replace" && opName != "remove" {
		return newProblem(http.StatusBadRequest, "invalidSyntax", "unsupported patch operation")
	}
	path := strings.TrimSpace(op.Path)
	if path == "" {
		if opName == "remove" {
			return newProblem(http.StatusBadRequest, "invalidPath", "path is required for remove")
		}
		return applyGroupPatchMap(state, opName, op.Value)
	}
	lowerPath := strings.ToLower(path)
	if isImmutablePath(lowerPath) {
		return newProblem(http.StatusBadRequest, "mutability", "immutable attribute cannot be modified")
	}
	if memberID, ok, prob := parseMemberFilterPath(path); ok || prob != nil {
		if prob != nil {
			return prob
		}
		return applyGroupMemberFilterPatch(state, opName, memberID, op.Value)
	}
	return applyGroupPatchPath(state, opName, lowerPath, op.Value)
}

func applyGroupPatchMap(state *groupState, opName string, raw json.RawMessage) *scimProblem {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return newProblem(http.StatusBadRequest, "invalidValue", "patch value is required")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return newProblem(http.StatusBadRequest, "invalidValue", "patch value must be an object")
	}
	if prob := checkImmutableKeys(obj); prob != nil {
		return prob
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		lower := strings.ToLower(strings.TrimSpace(key))
		if lower == "" {
			return newProblem(http.StatusBadRequest, "invalidPath", "patch path is required")
		}
		if isImmutablePath(lower) {
			return newProblem(http.StatusBadRequest, "mutability", "immutable attribute cannot be modified")
		}
		if prob := applyGroupPatchPath(state, opName, lower, obj[key]); prob != nil {
			return prob
		}
	}
	return nil
}

func applyGroupPatchPath(state *groupState, opName, lowerPath string, raw json.RawMessage) *scimProblem {
	switch lowerPath {
	case "displayname":
		if opName == "remove" {
			return newProblem(http.StatusBadRequest, "invalidValue", "displayName is required")
		}
		value, _, prob := decodePatchString(raw, false)
		if prob != nil {
			return prob
		}
		value = strings.TrimSpace(value)
		if value == "" {
			return newProblem(http.StatusBadRequest, "invalidValue", "displayName is required")
		}
		state.DisplayName = value
		state.displayNameSet = true
		return nil
	case "externalid":
		if opName == "remove" {
			state.ExternalID = ""
			state.externalIDSet = true
			return nil
		}
		value, _, prob := decodePatchString(raw, true)
		if prob != nil {
			return prob
		}
		state.ExternalID = strings.TrimSpace(value)
		state.externalIDSet = true
		return nil
	case "members":
		if opName == "remove" {
			ids, present, prob := parseMemberPatchValue(raw)
			if prob != nil {
				return prob
			}
			state.membersTouched = true
			if !present || len(ids) == 0 {
				state.MemberIDs = []string{}
				state.replaceMembers = true
				return nil
			}
			state.MemberIDs = removeMemberIDs(state.MemberIDs, ids)
			return nil
		}
		ids, present, prob := parseMemberPatchValue(raw)
		if prob != nil {
			return prob
		}
		if !present {
			return newProblem(http.StatusBadRequest, "invalidValue", "members value is required")
		}
		state.membersTouched = true
		if opName == "replace" {
			state.MemberIDs = uniqueMemberIDs(ids)
			state.replaceMembers = true
		} else {
			state.MemberIDs = appendMemberIDs(state.MemberIDs, ids)
		}
		return nil
	default:
		return newProblem(http.StatusBadRequest, "invalidPath", "unsupported patch path")
	}
}

func applyGroupMemberFilterPatch(state *groupState, opName, memberID string, raw json.RawMessage) *scimProblem {
	if opName == "remove" {
		state.membersTouched = true
		state.MemberIDs = removeMemberIDs(state.MemberIDs, []string{memberID})
		return nil
	}
	ids, present, prob := parseMemberPatchValue(raw)
	if prob != nil {
		return prob
	}
	if !present {
		return newProblem(http.StatusBadRequest, "invalidValue", "members value is required")
	}
	state.membersTouched = true
	if opName == "replace" {
		state.replaceMembers = true
		out := make([]string, 0, len(state.MemberIDs)+len(ids))
		replaced := false
		for _, existingID := range state.MemberIDs {
			if existingID == memberID && !replaced {
				out = append(out, ids...)
				replaced = true
				continue
			}
			out = append(out, existingID)
		}
		if !replaced {
			out = append(out, ids...)
		}
		state.MemberIDs = uniqueMemberIDs(out)
		return nil
	}
	state.MemberIDs = appendMemberIDs(state.MemberIDs, ids)
	return nil
}

func (h *Handler) handleDeleteGroup(w http.ResponseWriter, r *http.Request, tok *models.SCIMToken, id string) {
	now := h.now().UTC()
	var captured models.SecurityLogEvent
	params := store.SCIMGroupDeleteParams{
		WorkspaceID: tok.WorkspaceID,
		SCIMGroupID: id,
		Now:         now,
		BuildAudit:  scimGroupAuditBuilder(tok, tok.WorkspaceID, "scim.group.delete", "deleted SCIM group", &captured),
	}
	result, err := h.store.DeleteSCIMGroupAtomic(r.Context(), params)
	if err != nil {
		writeStoreError(w, err)
		return
	}
	if result != nil {
		h.deliverAudit(r.Context(), captured, result.AuditResult)
	}
	writeSCIMJSON(w, http.StatusNoContent, nil)
}
