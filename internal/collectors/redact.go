package collectors

import (
	"regexp"
	"strings"
)

// RedactedValue replaces scrubbed secret material.
const RedactedValue = "[REDACTED]"

var (
	pemBlockRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|SECRET|TOKEN|KEY|CERTIFICATE)[A-Z0-9 ]*-----.*?-----END [A-Z0-9 ]*-----`)

	unterminatedPEMRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|SECRET|TOKEN|KEY|CERTIFICATE)[A-Z0-9 ]*-----.*`)

	urlUserinfoRe = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s@]*:[^/\s]*)@`)

	urlSensitiveParamRe = regexp.MustCompile(`(?i)([?&])(password|pass|passwd|token|access_token|refresh_token|id_token|api_key|apikey|secret|client_secret|auth|key|sig|signature|x-amz-signature|x-amz-credential|x-amz-security-token|dsn|cookie|session|sessionid)=([^&\s#]*)`)

	httpAuthHeaderRe = regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*:\s*)(bearer|basic|token)\s+[^\s,;'"]+`)

	apiKeyHeaderRe = regexp.MustCompile(`(?i)(\bx-api-key\s*:\s*)[^\s,;'"]+`)

	standaloneAuthRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+([A-Za-z0-9\-._~+/]{12,}={0,3})`)

	tokenPrefixRe = regexp.MustCompile(`\b(?:vfk|vfa|vfo|vfe|vf|ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_\-]{4,}` +
		`|\bgithub_pat_[A-Za-z0-9_]{10,}` +
		`|\bglpat-[A-Za-z0-9_\-]{8,}` +
		`|\bnpm_[A-Za-z0-9]{8,}` +
		`|\bpypi-[A-Za-z0-9_\-]{8,}` +
		`|\bsk-[A-Za-z0-9_\-]{8,}` +
		`|\b(?:AKIA|ASIA)[0-9A-Z]{12,}` +
		`|\bxox[bpar]-[A-Za-z0-9\-]{8,}`)

	jwtRe = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`)

	headerFlagRe = regexp.MustCompile(`((?:^|[\s;|&(])(?:-H|--header)(?:\s*=\s*|\s+))("[^"]*"|'[^']*'|[^\s;|&]+)`)

	cookieFlagRe = regexp.MustCompile(`((?:^|[\s;|&(])-b(?:\s*=\s*|\s+))("[^"]*"|'[^']*'|[^\s;|&]+)`)

	userFlagRe = regexp.MustCompile(`((?:^|[\s;|&(])(?:-u|--user)(?:\s*=\s*|\s+))("[^"]*"|'[^']*'|[^\s;|&]+)`)

	longSecretFlagRe = regexp.MustCompile(`(?i)(--(?:password|passwd|pass|requirepass|masterauth|token|access-token|refresh-token|id-token|secret|client-secret|api-key|apikey|key|private-key|auth|auth-token|bearer|dsn|connection-string|cookie|session|basic-auth))(\s*=\s*|\s+)(?:(?:bearer|basic|token)\s+)?("[^"]*"|'[^']*'|[^\s;|&]+)`)

	mysqlPasswordRe = regexp.MustCompile(`((?:^|[\s;|&(])-p)(?:(\s*=\s*|\s+)("[^"]*"|'[^']*'|[^\s;|&]+)|([^\s;|&=][^\s;|&]*))`)

	envAssignmentRe = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*("[^"]*"|'[^']*'|[^\s;&|]+)`)
)

var sensitiveEnvTokens = []string{"PASS", "PWD", "SECRET", "TOKEN", "KEY", "AUTH", "CRED", "DSN", "COOKIE"}

var sensitiveHeaderTokens = []string{"authorization", "cookie", "token", "key", "secret", "auth"}

// ScrubSecrets replaces recognized secret values in text with RedactedValue.
func ScrubSecrets(text string) string {
	if text == "" {
		return text
	}
	text = pemBlockRe.ReplaceAllString(text, RedactedValue)
	text = unterminatedPEMRe.ReplaceAllString(text, RedactedValue)
	text = urlUserinfoRe.ReplaceAllString(text, "${1}"+RedactedValue+"@")
	text = urlSensitiveParamRe.ReplaceAllString(text, "${1}${2}="+RedactedValue)
	text = httpAuthHeaderRe.ReplaceAllString(text, "${1}${2} "+RedactedValue)
	text = apiKeyHeaderRe.ReplaceAllString(text, "${1}"+RedactedValue)
	text = redactStandaloneAuth(text)
	text = tokenPrefixRe.ReplaceAllString(text, RedactedValue)
	text = jwtRe.ReplaceAllString(text, RedactedValue)
	text = redactHeaderFlag(text)
	text = redactCookieFlag(text)
	text = redactUserFlag(text)
	text = longSecretFlagRe.ReplaceAllString(text, "${1}${2}"+RedactedValue)
	text = redactMysqlPassword(text)
	return redactEnvAssignments(text)
}

// RedactProcessArgs scrubs secrets from a process command line while preserving non-secret arguments.
func RedactProcessArgs(raw string) string {
	return ScrubSecrets(raw)
}

// SummarizeProcessArgs returns the retained argument summary for a process.
func SummarizeProcessArgs(comm, rawArgs string, retainArgs bool) string {
	if retainArgs {
		return truncateRunes(RedactProcessArgs(rawArgs), maxProcessArgs)
	}
	exe := strings.TrimSpace(ScrubSecrets(firstArgToken(rawArgs)))
	if exe == "" {
		exe = strings.TrimSpace(ScrubSecrets(comm))
	}
	return truncateRunes(exe, maxProcessArgs)
}

func redactStandaloneAuth(text string) string {
	return standaloneAuthRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := standaloneAuthRe.FindStringSubmatch(match)
		if sub == nil || !looksLikeCredential(sub[2]) {
			return match
		}
		return sub[1] + " " + RedactedValue
	})
}

func looksLikeCredential(value string) bool {
	if len(value) >= 20 {
		return true
	}
	for _, r := range value {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') || strings.ContainsRune("-._~+/=", r) {
			return true
		}
	}
	return false
}

func redactHeaderFlag(text string) string {
	return headerFlagRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := headerFlagRe.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		prefix, value := sub[1], sub[2]
		if !containsAnyToken(strings.ToLower(value), sensitiveHeaderTokens) {
			return match
		}
		quote := headerQuote(value)
		inner := strings.Trim(value, `"'`)
		if name, rest, ok := strings.Cut(inner, ":"); ok {
			name = strings.TrimSpace(name)
			if name != "" && rest != "" {
				return prefix + quote + name + ": " + RedactedValue + quote
			}
		}
		return prefix + quote + RedactedValue + quote
	})
}

func redactCookieFlag(text string) string {
	return cookieFlagRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := cookieFlagRe.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		quote := headerQuote(sub[2])
		return sub[1] + quote + RedactedValue + quote
	})
}

func redactUserFlag(text string) string {
	return userFlagRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := userFlagRe.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		prefix, value := sub[1], sub[2]
		inner := strings.Trim(value, `"'`)
		if !strings.Contains(inner, ":") || strings.Contains(inner, "://") {
			return match
		}
		quote := headerQuote(value)
		return prefix + quote + RedactedValue + quote
	})
}

func redactMysqlPassword(text string) string {
	isTar := strings.Contains(strings.ToLower(text), "tar ")
	return mysqlPasswordRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := mysqlPasswordRe.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		if sub[3] != "" {
			if !strings.Contains(sub[2], "=") && isPortSpec(strings.Trim(sub[3], `"'`)) {
				return match
			}
			return sub[1] + sub[2] + RedactedValue
		}
		if isTar && isTarFlagCluster(sub[4]) {
			return match
		}
		return sub[1] + RedactedValue
	})
}

func isPortSpec(value string) bool {
	if value == "" {
		return false
	}
	hasDigit := false
	for _, r := range value {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r == ':' || r == ',' || r == '-' || r == '.':
		default:
			return false
		}
	}
	return hasDigit
}

func isTarFlagCluster(value string) bool {
	if value == "" || len(value) > 6 {
		return false
	}
	for _, r := range value {
		if !strings.ContainsRune("xcvtfrzjvCfk", r) {
			return false
		}
	}
	return true
}

func redactEnvAssignments(text string) string {
	return envAssignmentRe.ReplaceAllStringFunc(text, func(match string) string {
		sub := envAssignmentRe.FindStringSubmatch(match)
		if sub == nil {
			return match
		}
		if !containsAnyToken(strings.ToUpper(sub[1]), sensitiveEnvTokens) {
			return match
		}
		return sub[1] + "=" + RedactedValue
	})
}

func containsAnyToken(value string, tokens []string) bool {
	for _, token := range tokens {
		if strings.Contains(value, token) {
			return true
		}
	}
	return false
}

func headerQuote(value string) string {
	if len(value) > 0 && (value[0] == '"' || value[0] == '\'') {
		return string(value[0])
	}
	return ""
}

func firstArgToken(raw string) string {
	raw = strings.TrimLeft(raw, " \t\r\n")
	if raw == "" {
		return ""
	}
	if raw[0] == '"' || raw[0] == '\'' {
		quote := raw[0]
		for i := 1; i < len(raw); i++ {
			if raw[i] == '\\' && quote == '"' {
				i++
				continue
			}
			if raw[i] == quote {
				return raw[1:i]
			}
		}
		return raw[1:]
	}
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case ' ', '\t', '\r', '\n':
			return raw[:i]
		}
	}
	return raw
}
