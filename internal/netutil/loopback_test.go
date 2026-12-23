package netutil

import "testing"

func TestValidateLoopbackAddr(t *testing.T) {
	for _, addr := range []string{
		"127.0.0.1:9091",
		"[::1]:9091",
		"127.0.0.1:1",
		"[::1]:65535",
	} {
		if err := ValidateLoopbackAddr(addr); err != nil {
			t.Errorf("ValidateLoopbackAddr(%q) = %v, want nil", addr, err)
		}
	}

	cases := map[string]string{
		"":                        `invalid listen address "": missing port in address`,
		":9091":                   `listen host "" must be a literal IP address`,
		"0.0.0.0:9091":            `listen host "0.0.0.0" must be 127.0.0.1 or ::1`,
		"[::]:9091":               `listen host "::" must be 127.0.0.1 or ::1`,
		"localhost:9091":          `listen host "localhost" must be a literal IP address`,
		"10.0.0.1:9091":           `listen host "10.0.0.1" must be 127.0.0.1 or ::1`,
		"192.168.1.1:9091":        `listen host "192.168.1.1" must be 127.0.0.1 or ::1`,
		"8.8.8.8:9091":            `listen host "8.8.8.8" must be 127.0.0.1 or ::1`,
		"[fe80::1%eth0]:9091":     `listen address "[fe80::1%eth0]:9091" must not include a zone`,
		"[::ffff:127.0.0.1]:9091": `listen host "::ffff:127.0.0.1" must be 127.0.0.1 or ::1`,
		"127.0.0.2:9091":          `listen host "127.0.0.2" must be 127.0.0.1 or ::1`,
		"127.0.0.1:0":             `listen port "0" must be in 1..65535`,
		"127.0.0.1:65536":         `listen port "65536" must be in 1..65535`,
		"127.0.0.1:-1":            `invalid listen port "-1"`,
		"127.0.0.1:abc":           `invalid listen port "abc"`,
		"127.0.0.1:+80":           `invalid listen port "+80"`,
		"127.0.0.1":               `invalid listen address "127.0.0.1": address 127.0.0.1: missing port in address`,
		"http://127.0.0.1:9091":   `invalid listen address "http://127.0.0.1:9091": address http://127.0.0.1:9091: too many colons in address`,
	}
	for addr, want := range cases {
		err := ValidateLoopbackAddr(addr)
		if err == nil {
			t.Errorf("ValidateLoopbackAddr(%q) = nil, want %q", addr, want)
			continue
		}
		if err.Error() != want {
			t.Errorf("ValidateLoopbackAddr(%q) = %q, want %q", addr, err.Error(), want)
		}
	}
}
