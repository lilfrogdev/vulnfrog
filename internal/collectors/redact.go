package collectors

import (
	"strings"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

// RedactedValue replaces scrubbed secret material.
const RedactedValue = secret.RedactedValue

// ScrubSecrets replaces recognized secret values in text with RedactedValue.
func ScrubSecrets(text string) string { return secret.ScrubSecrets(text) }

// RedactProcessArgs scrubs secrets from a process command line while preserving non-secret arguments.
func RedactProcessArgs(raw string) string { return secret.RedactProcessArgs(raw) }

// SummarizeProcessArgs returns the retained argument summary for a process.
func SummarizeProcessArgs(comm, rawArgs string, retainArgs bool) string {
	if retainArgs {
		return truncateRunes(secret.RedactProcessArgs(rawArgs), maxProcessArgs)
	}
	exe := strings.TrimSpace(secret.ScrubSecrets(secret.FirstArgToken(rawArgs)))
	if exe == "" {
		exe = strings.TrimSpace(secret.ScrubSecrets(comm))
	}
	return truncateRunes(exe, maxProcessArgs)
}
