package models

import (
	"fmt"
	"strings"
	"testing"
)

func TestValidateHostTagKey(t *testing.T) {
	cases := []struct {
		key   string
		valid bool
	}{
		{"a", true},
		{strings.Repeat("a", 64), true},
		{strings.Repeat("a", 65), false},
		{"", false},
		{"owner.team_a:prod/us+west-1", true},
		{"has space", false},
		{"has\nnewline", false},
		{"hé", false},
	}
	for _, tc := range cases {
		err := ValidateHostTagKey(tc.key)
		if (err == nil) != tc.valid {
			t.Fatalf("ValidateHostTagKey(%q) error = %v, want valid=%v", tc.key, err, tc.valid)
		}
	}
}

func TestValidateHostTagValue(t *testing.T) {
	cases := []struct {
		name  string
		value string
		valid bool
	}{
		{"empty", "", true},
		{"128 runes", strings.Repeat("界", 128), true},
		{"129 runes", strings.Repeat("界", 129), false},
		{"plain", "platform-team", true},
		{"newline", "a\nb", false},
		{"tab", "a\tb", false},
		{"carriage return", "a\rb", false},
		{"nul", "a\x00b", false},
		{"delete", "a\x7fb", false},
		{"invalid utf8", string([]byte{0xff, 0xfe}), false},
	}
	for _, tc := range cases {
		err := ValidateHostTagValue(tc.value)
		if (err == nil) != tc.valid {
			t.Fatalf("ValidateHostTagValue(%s) error = %v, want valid=%v", tc.name, err, tc.valid)
		}
	}
}

func TestValidateHostTagsLimits(t *testing.T) {
	makeTags := func(n int) map[string]string {
		tags := make(map[string]string, n)
		for i := 0; i < n; i++ {
			tags[fmt.Sprintf("k%d", i)] = "v"
		}
		return tags
	}
	if err := ValidateHostTags(makeTags(MaxHostTags)); err != nil {
		t.Fatalf("ValidateHostTags(%d tags) = %v, want nil", MaxHostTags, err)
	}
	if err := ValidateHostTags(makeTags(MaxHostTags + 1)); err == nil {
		t.Fatalf("ValidateHostTags(%d tags) = nil, want error", MaxHostTags+1)
	}
	if err := ValidateHostTags(map[string]string{"env": "prod"}); err != nil {
		t.Fatalf("ValidateHostTags(valid) = %v", err)
	}
	if err := ValidateHostTags(map[string]string{"bad key": "v"}); err == nil {
		t.Fatal("ValidateHostTags(invalid key) = nil, want error")
	}
	if err := ValidateHostTags(map[string]string{"env": "bad\nvalue"}); err == nil {
		t.Fatal("ValidateHostTags(invalid value) = nil, want error")
	}
	if err := ValidateHostTags(nil); err != nil {
		t.Fatalf("ValidateHostTags(nil) = %v, want nil", err)
	}
}

func TestParseTagPairs(t *testing.T) {
	tags, err := ParseTagPairs(nil)
	if err != nil {
		t.Fatalf("ParseTagPairs(nil) = %v", err)
	}
	if tags == nil || len(tags) != 0 {
		t.Fatalf("ParseTagPairs(nil) = %#v, want non-nil empty map", tags)
	}

	tags, err = ParseTagPairs([]string{"env=prod", "role=api", "flag"})
	if err != nil {
		t.Fatalf("ParseTagPairs(valid) = %v", err)
	}
	want := map[string]string{"env": "prod", "role": "api", "flag": ""}
	if len(tags) != len(want) {
		t.Fatalf("ParseTagPairs(tags) = %v, want %v", tags, want)
	}
	for k, v := range want {
		if tags[k] != v {
			t.Fatalf("ParseTagPairs()[%q] = %q, want %q", k, tags[k], v)
		}
	}

	tags, err = ParseTagPairs([]string{"a=b=c", "key="})
	if err != nil {
		t.Fatalf("ParseTagPairs(split) = %v", err)
	}
	if tags["a"] != "b=c" {
		t.Fatalf("ParseTagPairs first '=' split = %q, want %q", tags["a"], "b=c")
	}
	if v, ok := tags["key"]; !ok || v != "" {
		t.Fatalf("ParseTagPairs key-only value = %q (present=%v), want empty", v, ok)
	}

	for _, invalid := range [][]string{{"bad key=x"}, {"env=bad\nvalue"}, {""}} {
		if _, err := ParseTagPairs(invalid); err == nil {
			t.Fatalf("ParseTagPairs(%v) = nil error, want error", invalid)
		}
	}

	tooMany := make([]string, MaxHostTags+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("k%d=v", i)
	}
	if _, err := ParseTagPairs(tooMany); err == nil {
		t.Fatalf("ParseTagPairs(%d unique keys) = nil error, want error", len(tooMany))
	}
	if tags, err := ParseTagPairs([]string{"k=v", "k=v2"}); err != nil || tags["k"] != "v2" {
		t.Fatalf("ParseTagPairs(duplicate keys) = %v, %v; want last value", tags, err)
	}
}

func TestMatchHostTags(t *testing.T) {
	hostTags := map[string]string{"env": "prod", "role": "api", "flag": ""}
	cases := []struct {
		name   string
		filter map[string]string
		want   bool
	}{
		{"empty filter", nil, true},
		{"exact match", map[string]string{"env": "prod"}, true},
		{"key only", map[string]string{"role": ""}, true},
		{"and all match", map[string]string{"env": "prod", "role": "api"}, true},
		{"and one mismatch", map[string]string{"env": "prod", "role": "db"}, false},
		{"missing key", map[string]string{"owner": ""}, false},
		{"value mismatch", map[string]string{"env": "staging"}, false},
		{"empty value matches any", map[string]string{"flag": ""}, true},
	}
	for _, tc := range cases {
		if got := MatchHostTags(hostTags, tc.filter); got != tc.want {
			t.Fatalf("MatchHostTags(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}
