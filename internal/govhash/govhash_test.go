package govhash

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
)

func TestEntryHashMatchesCanonicalLayout(t *testing.T) {
	prev := sha256.Sum256([]byte("prev"))
	payload := sha256.Sum256([]byte("payload"))
	for _, tc := range []struct {
		name string
		ws   string
		ev   string
	}{
		{"stack_path", "ws_default", "aud_12345"},
		{"heap_path", strings.Repeat("w", 200), strings.Repeat("e", 100)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EntryHash(tc.ws, 42, prev, tc.ev, 1700000000123, payload)
			var wantBuf []byte
			wantBuf = append(wantBuf, DomainSeparator...)
			wantBuf = binary.BigEndian.AppendUint32(wantBuf, uint32(len(tc.ws)))
			wantBuf = append(wantBuf, tc.ws...)
			wantBuf = binary.BigEndian.AppendUint64(wantBuf, 42)
			wantBuf = append(wantBuf, prev[:]...)
			wantBuf = binary.BigEndian.AppendUint32(wantBuf, uint32(len(tc.ev)))
			wantBuf = append(wantBuf, tc.ev...)
			wantBuf = binary.BigEndian.AppendUint64(wantBuf, 1700000000123)
			wantBuf = append(wantBuf, payload[:]...)
			want := sha256.Sum256(wantBuf)
			if got != want {
				t.Fatalf("EntryHash mismatch: got %x, want %x", got, want)
			}
		})
	}
}
