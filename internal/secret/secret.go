package secret

import (
	"fmt"
	"net/url"
	"strings"
)

const (
	Masked       = "********"
	MaskedPrefix = "****"

	redacted = "REDACTED"
)

// MinHMACSecretBytes is Vulnfrog's minimum HMAC key length (exceeding Go strict FIPS's 14-byte floor).
const MinHMACSecretBytes = 16

// ValidateHMACSecret rejects HMAC keys shorter than MinHMACSecretBytes (128 bits).
func ValidateHMACSecret(name, value string) error {
	if len(value) < MinHMACSecretBytes {
		return fmt.Errorf("%s must be at least %d bytes (128 bits) by Vulnfrog policy (Go strict FIPS requires at least 14 bytes / 112 bits); 32+ bytes recommended", name, MinHMACSecretBytes)
	}
	return nil
}

// ValidateOptionalHMACSecret allows an unset secret but validates any provided value.
func ValidateOptionalHMACSecret(name, value string) error {
	if value == "" {
		return nil
	}
	return ValidateHMACSecret(name, value)
}

// Mask reveals the last 4 runes only when val is longer than minVisibleLen and 4 runes.
func Mask(val string, minVisibleLen int) string {
	runes := []rune(val)
	if len(runes) == 0 {
		return ""
	}
	if len(runes) > 4 && len(runes) > minVisibleLen {
		return MaskedPrefix + string(runes[len(runes)-4:])
	}
	return Masked
}

func IsMasked(val, existing string, minVisibleLen int) bool {
	if val == Masked {
		return true
	}
	return existing != "" && val == Mask(existing, minVisibleLen)
}

func MaskMap(cfg map[string]string, isSensitive func(string) bool, minVisibleLen int, nilAsEmpty bool) map[string]string {
	if cfg == nil {
		if nilAsEmpty {
			return map[string]string{}
		}
		return nil
	}
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		if v != "" && isSensitiveKey(isSensitive, k) {
			out[k] = Mask(v, minVisibleLen)
			continue
		}
		out[k] = v
	}
	return out
}

func MergeMasked(incoming, existing map[string]string, isSensitive func(string) bool, minVisibleLen int, nilReturnsExisting, preserveEmpty bool) map[string]string {
	if incoming == nil {
		if nilReturnsExisting {
			return cloneMap(existing)
		}
		return nil
	}
	out := cloneMap(existing)
	if out == nil {
		out = make(map[string]string, len(incoming))
	}
	for k, v := range incoming {
		if isSensitiveKey(isSensitive, k) {
			if IsMasked(v, existing[k], minVisibleLen) {
				out[k] = existing[k]
				continue
			}
			if preserveEmpty && v == "" {
				if prev, ok := existing[k]; ok {
					out[k] = prev
				} else {
					out[k] = ""
				}
				continue
			}
		}
		out[k] = v
	}
	return out
}

func HasUnresolved(cfg map[string]string, isSensitive func(string) bool) bool {
	for k, v := range cfg {
		if !isSensitiveKey(isSensitive, k) {
			continue
		}
		if v == Masked || strings.HasPrefix(v, MaskedPrefix) {
			return true
		}
	}
	return false
}

// SanitizeURLSecrets redacts userinfo and sensitive query parameters in a URL string.
func SanitizeURLSecrets(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	changed := false
	if u.User != nil {
		u.User = url.User(redacted)
		changed = true
	}
	if u.RawQuery != "" {
		query := u.Query()
		queryChanged := false
		for key := range query {
			if isSensitiveParam(key) {
				query.Set(key, redacted)
				queryChanged = true
			}
		}
		if queryChanged {
			u.RawQuery = query.Encode()
			changed = true
		}
	}
	if !changed {
		return raw
	}
	return u.String()
}

func isSensitiveKey(isSensitive func(string) bool, key string) bool {
	return isSensitive != nil && isSensitive(key)
}

func cloneMap(cfg map[string]string) map[string]string {
	if cfg == nil {
		return nil
	}
	out := make(map[string]string, len(cfg))
	for k, v := range cfg {
		out[k] = v
	}
	return out
}

var sensitiveParamFragments = []string{"secret", "token", "password", "signature", "apikey"}

func normalizeSensitiveParam(lower string) string {
	first := strings.IndexAny(lower, "-_. ")
	if first < 0 {
		return lower
	}
	var b strings.Builder
	b.Grow(len(lower))
	b.WriteString(lower[:first])
	for i := first; i < len(lower); i++ {
		switch lower[i] {
		case '-', '_', '.', ' ':
		default:
			b.WriteByte(lower[i])
		}
	}
	return b.String()
}

func isSensitiveParam(key string) bool {
	normalized := normalizeSensitiveParam(strings.ToLower(strings.TrimSpace(key)))
	switch normalized {
	case "token", "key", "secret", "apikey", "accesstoken", "sig", "signature", "password", "auth", "authorization":
		return true
	}
	for _, fragment := range sensitiveParamFragments {
		if strings.Contains(normalized, fragment) {
			return true
		}
	}
	return false
}
