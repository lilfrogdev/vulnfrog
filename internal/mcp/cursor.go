package mcp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/auth"
)

const (
	cursorPurpose         = "vf-mcp-events-cursor/v1"
	resourceCursorPurpose = "vf-mcp-resources-cursor/v1"
	cursorVersion         = 1
)

var errInvalidCursor = errors.New("invalid cursor")

type eventCursor struct {
	Purpose     string `json:"purpose"`
	Version     int    `json:"version"`
	WorkspaceID string `json:"workspace_id"`
	Subject     string `json:"subject"`
	Event       string `json:"event"`
	ArgsHash    string `json:"args_hash"`
	Seq         int64  `json:"seq"`
}

func canonicalCursorSubject(p *auth.Principal) string {
	if p == nil {
		return ""
	}
	if p.UserID != "" {
		return "user:" + p.UserID
	}
	switch p.Kind {
	case auth.PrincipalOAuth:
		return "oauth_token:" + p.ID
	case auth.PrincipalAPIKey:
		return "api_key:" + p.ID
	default:
		return string(p.Kind) + ":" + p.ID
	}
}

func canonicalEventArgsHash(hostID, minSeverity string) string {
	h := sha256.New()
	writeLenPrefixed(h, hostID)
	writeLenPrefixed(h, minSeverity)
	return hex.EncodeToString(h.Sum(nil))
}

type hashWriter interface {
	Write([]byte) (int, error)
}

func writeLenPrefixed(h hashWriter, value string) {
	var lenBuf [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(lenBuf[:], uint64(len(value)))
	_, _ = h.Write(lenBuf[:n])
	_, _ = h.Write([]byte(value))
}

func (s *Server) sealEventCursor(workspaceID, subject, event, argsHash string, seq int64) (string, error) {
	if s.auth == nil {
		return "", errInvalidCursor
	}
	payload, err := json.Marshal(eventCursor{
		Purpose:     cursorPurpose,
		Version:     cursorVersion,
		WorkspaceID: workspaceID,
		Subject:     subject,
		Event:       event,
		ArgsHash:    argsHash,
		Seq:         seq,
	})
	if err != nil {
		return "", err
	}
	return s.auth.SealEventCursor(payload)
}

func isCanonicalCursorEncoding(raw string) bool {
	if raw == "" {
		return false
	}
	var body string
	if strings.HasPrefix(raw, "m2.") {
		body = strings.TrimPrefix(raw, "m2.")
	} else if strings.Contains(raw, ".") {
		return false
	} else {
		body = raw
	}
	if body == "" {
		return false
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(body)
	return err == nil && base64.RawURLEncoding.EncodeToString(decoded) == body
}

func (s *Server) openEventCursor(raw, workspaceID, subject, event, argsHash string) (int64, error) {
	if s.auth == nil || !isCanonicalCursorEncoding(raw) {
		return 0, errInvalidCursor
	}
	payload, err := s.auth.OpenEventCursor(raw)
	if err != nil {
		return 0, errInvalidCursor
	}
	var cur eventCursor
	if err := json.Unmarshal(payload, &cur); err != nil {
		return 0, errInvalidCursor
	}
	if cur.Version != cursorVersion || cur.Seq < 0 || cur.Purpose != cursorPurpose {
		return 0, errInvalidCursor
	}
	if !constantTimeEqual(cur.WorkspaceID, workspaceID) ||
		!constantTimeEqual(cur.Subject, subject) ||
		!constantTimeEqual(cur.Event, event) ||
		!constantTimeEqual(cur.ArgsHash, argsHash) {
		return 0, errInvalidCursor
	}
	return cur.Seq, nil
}

func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

type resourceCursor struct {
	Purpose     string `json:"purpose"`
	Version     int    `json:"version"`
	WorkspaceID string `json:"workspace_id"`
	Subject     string `json:"subject"`
	FilterHash  string `json:"filter_hash"`
	Section     string `json:"section,omitempty"`
	AfterID     string `json:"after_id,omitempty"`
	SubOffset   int    `json:"sub_offset,omitempty"`
}

type resourceCursorState struct {
	Section   string
	AfterID   string
	SubOffset int
}

func (s *Server) sealResourceCursor(workspaceID, subject, filterHash string, state resourceCursorState) (string, error) {
	if s.auth == nil {
		return "", errInvalidCursor
	}
	payload, err := json.Marshal(resourceCursor{
		Purpose:     resourceCursorPurpose,
		Version:     cursorVersion,
		WorkspaceID: workspaceID,
		Subject:     subject,
		FilterHash:  filterHash,
		Section:     state.Section,
		AfterID:     state.AfterID,
		SubOffset:   state.SubOffset,
	})
	if err != nil {
		return "", err
	}
	return s.auth.SealEventCursor(payload)
}

func (s *Server) openResourceCursor(raw, workspaceID, subject, filterHash string) (resourceCursorState, error) {
	if s.auth == nil || !isCanonicalCursorEncoding(raw) {
		return resourceCursorState{}, errInvalidCursor
	}
	payload, err := s.auth.OpenEventCursor(raw)
	if err != nil {
		return resourceCursorState{}, errInvalidCursor
	}
	var cur resourceCursor
	if err := json.Unmarshal(payload, &cur); err != nil {
		return resourceCursorState{}, errInvalidCursor
	}
	if cur.Version != cursorVersion || cur.SubOffset < 0 || cur.SubOffset > 3 || cur.Purpose != resourceCursorPurpose {
		return resourceCursorState{}, errInvalidCursor
	}
	switch cur.Section {
	case resourceSectionCaseToken, resourceSectionCases, resourceSectionHosts, resourceSectionCBOM, resourceSectionLessons, resourceSectionCloud, resourceSectionDone:
	default:
		return resourceCursorState{}, errInvalidCursor
	}
	if len(cur.AfterID) > maxResourceIDLength {
		return resourceCursorState{}, errInvalidCursor
	}
	if !constantTimeEqual(cur.WorkspaceID, workspaceID) ||
		!constantTimeEqual(cur.Subject, subject) ||
		!constantTimeEqual(cur.FilterHash, filterHash) {
		return resourceCursorState{}, errInvalidCursor
	}
	return resourceCursorState{Section: cur.Section, AfterID: cur.AfterID, SubOffset: cur.SubOffset}, nil
}
