package collectors

import (
	"testing"

	"github.com/lilfrogdev/vulnfrog/internal/secret"
)

func TestRedactAliasesForwardToSecret(t *testing.T) {
	t.Parallel()
	raw := "curl -u admin:s3cr3t https://x"
	if got, want := ScrubSecrets(raw), secret.ScrubSecrets(raw); got != want {
		t.Errorf("ScrubSecrets alias = %q, want %q", got, want)
	}
	if got, want := RedactProcessArgs(raw), secret.RedactProcessArgs(raw); got != want {
		t.Errorf("RedactProcessArgs alias = %q, want %q", got, want)
	}
	if RedactedValue != secret.RedactedValue {
		t.Errorf("RedactedValue alias = %q, want %q", RedactedValue, secret.RedactedValue)
	}
}

func TestSummarizeProcessArgs(t *testing.T) {
	t.Parallel()
	if got := SummarizeProcessArgs("sshd", "/usr/sbin/sshd -D --password=hunter2", false); got != "/usr/sbin/sshd" {
		t.Errorf("default summary = %q, want executable only", got)
	}
	if got := SummarizeProcessArgs("sshd", "", false); got != "sshd" {
		t.Errorf("empty args summary = %q, want comm fallback", got)
	}
	if got := SummarizeProcessArgs("app", `"C:\Program Files\app.exe" --token=abc`, false); got != `C:\Program Files\app.exe` {
		t.Errorf("quoted executable summary = %q", got)
	}
	if got := SummarizeProcessArgs("app", "app --token=abc --verbose", true); got != "app --token=[REDACTED] --verbose" {
		t.Errorf("retained summary = %q", got)
	}
	if got := SummarizeProcessArgs("app", "app --password=[REDACTED]", true); got != "app --password=[REDACTED]" {
		t.Errorf("retained secret summary = %q", got)
	}
}
