package client

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type APIError struct {
	StatusCode int
	Message    string
	Code       string
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("HTTP %d", e.StatusCode)
	if e.Message != "" {
		msg += ": " + e.Message
	}
	if e.StatusCode == http.StatusUnauthorized {
		msg += " (hint: run 'vulnfrog login <server-url>' or set VULNFROG_URL and VULNFROG_API_KEY)"
	}
	return msg
}

type apiErrorPayload struct {
	Error            string
	ErrorDescription string
}

func decodeAPIErrorPayload(data []byte) (apiErrorPayload, bool) {
	var raw struct {
		Error            json.RawMessage `json:"error"`
		ErrorDescription json.RawMessage `json:"error_description"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return apiErrorPayload{}, false
	}
	var payload apiErrorPayload
	if len(raw.Error) > 0 {
		_ = json.Unmarshal(raw.Error, &payload.Error)
	}
	if len(raw.ErrorDescription) > 0 {
		_ = json.Unmarshal(raw.ErrorDescription, &payload.ErrorDescription)
	}
	return payload, true
}

func NewAPIError(status int, data []byte) *APIError {
	payload, decoded := decodeAPIErrorPayload(data)
	return &APIError{
		StatusCode: status,
		Message:    apiErrorMessageFromPayload(status, data, payload, decoded),
		Code:       apiErrorCodeFromPayload(payload, decoded),
	}
}

func apiErrorCodeFromPayload(payload apiErrorPayload, decoded bool) string {
	if decoded {
		return strings.TrimSpace(payload.Error)
	}
	return ""
}

func apiErrorMessageFromPayload(status int, data []byte, payload apiErrorPayload, decoded bool) string {
	if decoded {
		if msg := strings.TrimSpace(payload.ErrorDescription); msg != "" {
			return shortenMessage(msg)
		}
		if msg := strings.TrimSpace(payload.Error); msg != "" {
			return shortenMessage(msg)
		}
	}
	if msg := strings.TrimSpace(string(data)); msg != "" {
		return shortenMessage(msg)
	}
	return http.StatusText(status)
}

func shortenMessage(s string) string {
	s = strings.TrimSpace(s)
	runes := []rune(s)
	if len(runes) > 200 {
		return string(runes[:200]) + "..."
	}
	return s
}
