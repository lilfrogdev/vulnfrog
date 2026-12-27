package main

import (
	"strings"
	"testing"
)

func completionTestLines(script, needle string) string {
	var matched []string
	for _, line := range strings.Split(script, "\n") {
		if strings.Contains(line, needle) {
			matched = append(matched, line)
		}
	}
	return strings.Join(matched, "\n")
}

func TestCompletionAutoUpgradeFlags(t *testing.T) {
	t.Parallel()
	scripts := map[string]string{
		"bash": bashCompletionScript(),
		"zsh":  zshCompletionScript(),
		"fish": fishCompletionScript(),
	}
	allFlags := []string{
		"--mirror-agents", "--agent-mirror-dir", "--release-pubkey",
		"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey",
		"--agent-enable-auto-upgrade", "--agent-upgrade-wave", "--agent-upgrade-pubkey",
	}
	for shell, script := range scripts {
		for _, flag := range allFlags {
			if !strings.Contains(script, flag) {
				t.Fatalf("%s completion missing %q", shell, flag)
			}
		}
	}

	type completionCase struct {
		needle string
		want   []string
		reject []string
	}
	check := func(t *testing.T, shell, script string, cases []completionCase) {
		t.Helper()
		for _, tc := range cases {
			line := completionTestLines(script, tc.needle)
			if line == "" {
				t.Fatalf("%s completion missing %q", shell, tc.needle)
			}
			for _, want := range tc.want {
				if !strings.Contains(line, want) {
					t.Fatalf("%s %s line missing %q: %s", shell, tc.needle, want, line)
				}
			}
			for _, reject := range tc.reject {
				if strings.Contains(line, reject) {
					t.Fatalf("%s %s line leaked %q: %s", shell, tc.needle, reject, line)
				}
			}
		}
	}

	check(t, "bash", scripts["bash"], []completionCase{
		{"upgrade) COMPREPLY=", []string{"--mirror-agents", "--agent-mirror-dir", "--release-pubkey"}, nil},
		{"setup) COMPREPLY=", []string{"--agent-enable-auto-upgrade", "--agent-upgrade-wave", "--agent-upgrade-pubkey"}, nil},
		{"'enroll ssh') COMPREPLY=", []string{"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"}, nil},
		{"enroll) COMPREPLY=", []string{"create", "approve", "ssh"}, []string{"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"}},
	})

	check(t, "zsh", scripts["zsh"], []completionCase{
		{"upgrade) _values", []string{"--mirror-agents", "--agent-mirror-dir", "--release-pubkey"}, nil},
		{"setup) _values", []string{"--agent-enable-auto-upgrade", "--agent-upgrade-wave", "--agent-upgrade-pubkey"}, nil},
		{"'enroll ssh') _values", []string{"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"}, nil},
		{"enroll) _values", []string{"create", "approve", "ssh"}, []string{"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"}},
	})

	check(t, "fish", scripts["fish"], []completionCase{
		{"__fish_seen_subcommand_from upgrade'", []string{"--mirror-agents", "--agent-mirror-dir", "--release-pubkey"}, nil},
		{"__fish_seen_subcommand_from setup'", []string{"--agent-enable-auto-upgrade", "--agent-upgrade-wave", "--agent-upgrade-pubkey"}, nil},
		{"__vulnfrog_subcmd_is enroll ssh'", []string{"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"}, []string{"__fish_seen_subcommand_from"}},
		{"__fish_seen_subcommand_from enroll' -a 'create", []string{"create", "approve", "ssh"}, []string{"--enable-auto-upgrade", "--upgrade-wave", "--upgrade-pubkey"}},
	})

	check(t, "bash", scripts["bash"], []completionCase{
		{"--url|--key|--workspace|--client-tls-min-version) return 0", []string{"--url", "--key", "--workspace", "--client-tls-min-version"}, nil},
		{"--url|--key|--workspace|--client-tls-min-version) skip=1", []string{"--url", "--key", "--workspace", "--client-tls-min-version"}, nil},
	})
	check(t, "zsh", scripts["zsh"], []completionCase{
		{"--url|--key|--workspace|--client-tls-min-version) return 0", []string{"--url", "--key", "--workspace", "--client-tls-min-version"}, nil},
		{"--url|--key|--workspace|--client-tls-min-version) skip=1", []string{"--url", "--key", "--workspace", "--client-tls-min-version"}, nil},
	})

	fishScript := scripts["fish"]
	for _, want := range []string{
		"function __vulnfrog_subcmd_is",
		"commandline -opc",
		"case '--url' '--key' '--workspace' '--client-tls-min-version'",
		"case '--json' '-*'",
		"set positional $positional $word",
		"__vulnfrog_subcmd_is enroll ssh'",
	} {
		if !strings.Contains(fishScript, want) {
			t.Fatalf("fish completion missing positional helper detail %q:\n%s", want, fishScript)
		}
	}
	if strings.Contains(fishScript, "__fish_seen_subcommand_from enroll; and __fish_seen_subcommand_from ssh") {
		t.Fatalf("fish completion still matches nested subcommands anywhere in arguments:\n%s", fishScript)
	}
}
