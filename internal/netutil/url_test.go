package netutil

import (
	"strings"
	"testing"
)

func TestValidateBaseURL(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://hub.example.com/", "https://hub.example.com"},
		{"HTTP://localhost:8080/", "http://localhost:8080"},
		{"https://127.0.0.1:8443/", "https://127.0.0.1:8443"},
		{"https://[::1]:8443/", "https://[::1]:8443"},
		{"https://hub.example.com:65535", "https://hub.example.com:65535"},
		{"https://123.example.com", "https://123.example.com"},
		{"https://[2001:db8::1]", "https://[2001:db8::1]"},
		{"https://[2001:db8::1]:8443", "https://[2001:db8::1]:8443"},
	}
	for _, tc := range valid {
		got, err := ValidateBaseURL(tc.in)
		if err != nil || got != tc.want {
			t.Errorf("ValidateBaseURL(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"   ",
		"ftp://hub.example.com",
		"https://",
		"https://:8080",
		"https://hub.example.com:",
		"https://hub.example.com:0",
		"https://hub.example.com:65536",
		"https://hub.example.com:99999",
		"https://999.999.999.999",
		"https://127.0.0.1.5",
		"https://12345",
		"https://hub.example.com/vulnfrog",
		"https://hub.example.com//",
		"https://hub.example.com/%2f",
		"https://hub.example.com?",
		"https://hub.example.com?a=1",
		"https://hub.example.com#",
		"https://hub.example.com#frag",
		"https://user:pass@hub.example.com",
		"https://hub.example.com\r\n",
		"https://hub .example.com",
		"https://hub.example.com';id;#",
		"https://[fe80::1%25eth0]:8443",
		"https://[hub.example.com]",
		"https://[hub.example.com]:8443",
		"https://[127.0.0.1]",
		"https://[127.0.0.1]:8443",
		"https://2001:db8::1:8443",
		"https://2001:db8::1",
		"https://[::1]extra",
		"https://hub.example.com]",
	}
	for _, raw := range invalid {
		if got, err := ValidateBaseURL(raw); err == nil {
			t.Errorf("ValidateBaseURL(%q) = %q, want error", raw, got)
		}
	}

	secretCases := []struct {
		raw    string
		secret string
	}{
		{"https://alice:topsecretpass@hub.example.com", "topsecretpass"},
		{"https://hub.example.com?token=secretquerytok", "secretquerytok"},
		{"https://hub.example.com#secretfrag", "secretfrag"},
		{"https://alice:ctrlsecret@hub.example.com\r\n", "ctrlsecret"},
	}
	for _, tc := range secretCases {
		_, err := ValidateBaseURL(tc.raw)
		if err == nil {
			t.Fatalf("ValidateBaseURL(%q) = nil error, want error", tc.raw)
		}
		if strings.Contains(err.Error(), tc.secret) {
			t.Errorf("ValidateBaseURL error leaked secret %q: %v", tc.secret, err)
		}
	}
}
