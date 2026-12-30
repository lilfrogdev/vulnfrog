package purl

import "testing"

func TestR103NumericReleaseAndEmptyQualifiers(t *testing.T) {
	for _, raw := range []string{"3.15.0", "v3.15.0"} {
		if family, release, ok := ParseDistro(raw); !ok || family != "" || release != "3.15.0" {
			t.Errorf("%q gave %q %q %v", raw, family, release, ok)
		}
	}
	for _, raw := range []string{"3..15", "v", "3.15junk", "-3.15", "3."} {
		if _, _, ok := ParseDistro(raw); ok {
			t.Errorf("invalid release accepted: %q", raw)
		}
	}
	for _, q := range []string{"?", "?arch=", "?&&arch=&", "?arch=amd64&&arch=&"} {
		p, err := Parse("pkg:npm/foo@1.0.0" + q)
		if err != nil || p.Name != "foo" || p.Version != "1.0.0" {
			t.Fatalf("%q gave %+v, %v", q, p, err)
		}
		for k, v := range p.Qualifiers {
			if k != "arch" || v != "amd64" {
				t.Fatalf("%q retained empty qualifier: %+v", q, p)
			}
		}
	}
}
