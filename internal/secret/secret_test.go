package secret

import (
	"strings"
	"testing"
)

func TestMask(t *testing.T) {
	cases := []struct {
		val           string
		minVisibleLen int
		want          string
	}{
		{"", 8, ""},
		{"", 4, ""},
		{"short", 8, Masked},
		{"supersecretvalue", 8, "****alue"},
		{"exactly8", 8, Masked},
		{"ninechars", 8, "****hars"},
		{"abcde", 4, "****bcde"},
		{"abcd", 4, Masked},
		{"abc", 1, Masked},
		{"sëcretvalue", 8, "****alue"},
	}
	for _, tc := range cases {
		if got := Mask(tc.val, tc.minVisibleLen); got != tc.want {
			t.Errorf("Mask(%q, %d) = %q, want %q", tc.val, tc.minVisibleLen, got, tc.want)
		}
	}
}

func TestIsMasked(t *testing.T) {
	if !IsMasked(Masked, "anything", 8) {
		t.Error("masked sentinel must be recognized")
	}
	if !IsMasked("****tail", "somelongsecret-tail", 8) {
		t.Error("mask of the existing value must be recognized")
	}
	if IsMasked("realsecret", "realsecret", 8) {
		t.Error("plaintext matching existing must not be treated as masked")
	}
	if IsMasked("****tail", "", 8) {
		t.Error("masked value without existing value must not match")
	}
	if IsMasked("", "", 8) {
		t.Error("empty value must not be masked")
	}
}

func TestMaskMap(t *testing.T) {
	cfg := map[string]string{"token": "supersecretvalue", "url": "https://example.com", "empty": ""}
	sensitive := func(k string) bool { return k == "token" || k == "empty" }

	got := MaskMap(cfg, sensitive, 8, false)
	if got["token"] != "****alue" {
		t.Errorf("token = %q, want masked", got["token"])
	}
	if got["url"] != "https://example.com" {
		t.Errorf("non-sensitive key changed: %q", got["url"])
	}
	if got["empty"] != "" {
		t.Errorf("empty sensitive value must stay empty, got %q", got["empty"])
	}
	if cfg["token"] != "supersecretvalue" {
		t.Error("MaskMap mutated the input map")
	}

	if MaskMap(nil, sensitive, 8, false) != nil {
		t.Error("nil cfg must return nil")
	}
	if out := MaskMap(nil, sensitive, 8, true); out == nil || len(out) != 0 {
		t.Error("nil cfg with nilAsEmpty must return an empty map")
	}
}

func TestMergeMasked(t *testing.T) {
	existing := map[string]string{"token": "supersecretvalue", "url": "https://old.example"}
	incoming := map[string]string{"token": Masked, "url": "https://new.example"}
	sensitive := func(k string) bool { return k == "token" }

	got := MergeMasked(incoming, existing, sensitive, 8, false, false)
	if got["token"] != "supersecretvalue" {
		t.Errorf("token = %q, want preserved existing", got["token"])
	}
	if got["url"] != "https://new.example" {
		t.Errorf("url = %q, want incoming", got["url"])
	}

	got = MergeMasked(map[string]string{"token": "brandnewsecret"}, existing, sensitive, 8, false, false)
	if got["token"] != "brandnewsecret" {
		t.Errorf("token = %q, want incoming replacement", got["token"])
	}

	got = MergeMasked(map[string]string{"token": ""}, existing, sensitive, 8, false, true)
	if got["token"] != "supersecretvalue" {
		t.Errorf("preserveEmpty token = %q, want existing", got["token"])
	}

	got = MergeMasked(map[string]string{"token": ""}, existing, sensitive, 8, false, false)
	if got["token"] != "" {
		t.Errorf("empty incoming token = %q, want cleared", got["token"])
	}

	got = MergeMasked(map[string]string{"token": MaskedPrefix + "alue"}, map[string]string{"token": "supersecretvalue"}, sensitive, 8, false, false)
	if got["token"] != "supersecretvalue" {
		t.Errorf("prefix-masked token = %q, want preserved existing", got["token"])
	}

	if got := MergeMasked(nil, existing, sensitive, 8, false, false); got != nil {
		t.Error("nil incoming must return nil when nilReturnsExisting is false")
	}
	cloned := MergeMasked(nil, existing, sensitive, 8, true, false)
	if cloned["token"] != "supersecretvalue" {
		t.Error("nil incoming must return existing when requested")
	}
	cloned["token"] = "mutated"
	if existing["token"] != "supersecretvalue" {
		t.Error("cloned existing map must not alias the original")
	}
	if MergeMasked(nil, nil, sensitive, 8, true, false) != nil {
		t.Error("cloning nil existing must stay nil")
	}
}

func TestHasUnresolved(t *testing.T) {
	sensitive := func(k string) bool { return k == "token" }
	cases := []struct {
		cfg  map[string]string
		want bool
	}{
		{map[string]string{"token": Masked}, true},
		{map[string]string{"token": MaskedPrefix + "alue"}, true},
		{map[string]string{"token": "realsecret"}, false},
		{map[string]string{"token": ""}, false},
		{map[string]string{"url": Masked}, false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := HasUnresolved(tc.cfg, sensitive); got != tc.want {
			t.Errorf("HasUnresolved(%v) = %v, want %v", tc.cfg, got, tc.want)
		}
	}
}

func TestSanitizeURLSecrets(t *testing.T) {
	raw := "https://user:pass@example.com/hook?token=sekret&sig=abc123&foo=bar"
	got := SanitizeURLSecrets(raw)
	for _, leak := range []string{"user", "pass", "sekret", "abc123"} {
		if strings.Contains(got, leak) {
			t.Errorf("SanitizeURLSecrets leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "foo=bar") {
		t.Errorf("non-sensitive params must be kept: %s", got)
	}
	if !strings.Contains(got, "example.com") {
		t.Errorf("host must be kept: %s", got)
	}

	clean := "https://example.com/path?page=2"
	if got := SanitizeURLSecrets(clean); got != clean {
		t.Errorf("clean url changed: %q", got)
	}

	for _, raw := range []string{
		"https://e.example/?api_key=sekret",
		"https://e.example/?access_token=sekret",
		"https://e.example/?password=sekret",
		"https://e.example/?client_secret=sekret",
		"https://e.example/?signature=sekret",
	} {
		if strings.Contains(SanitizeURLSecrets(raw), "sekret") {
			t.Errorf("SanitizeURLSecrets(%q) leaked secret", raw)
		}
	}
}

func TestValidateHMACSecret(t *testing.T) {
	if err := ValidateOptionalHMACSecret("session_secret", ""); err != nil {
		t.Errorf("empty optional secret rejected: %v", err)
	}
	if err := ValidateHMACSecret("session_secret", ""); err == nil {
		t.Error("empty required secret accepted")
	}
	if err := ValidateHMACSecret("session_secret", strings.Repeat("a", 15)); err == nil {
		t.Error("15-byte secret accepted")
	} else if !strings.Contains(err.Error(), "session_secret") {
		t.Errorf("error does not name the secret: %v", err)
	}
	if err := ValidateHMACSecret("session_secret", strings.Repeat("a", 16)); err != nil {
		t.Errorf("16-byte secret rejected: %v", err)
	}
	if err := ValidateHMACSecret("session_secret", strings.Repeat("a", 32)); err != nil {
		t.Errorf("32-byte secret rejected: %v", err)
	}
	if err := ValidateOptionalHMACSecret("session_secret", strings.Repeat("a", 15)); err == nil {
		t.Error("15-byte optional secret accepted")
	}
}
