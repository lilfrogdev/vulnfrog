package sqlutil

import (
	"encoding/base64"
	"reflect"
	"testing"
)

func TestRebind(t *testing.T) {
	query := `SELECT ?, 'it''s ?', "a""?", /* ? /* ? */ ? */ ?, -- ?
		$tag$'?'$tag$, $$?$$, E'it\'s ?', ?, ? /* ?`
	want := `SELECT $1, 'it''s ?', "a""?", /* ? /* ? */ ? */ $2, -- ?
		$tag$'?'$tag$, $$?$$, E'it\'s ?', $3, $4 /* ?`
	if got := Rebind(DialectPostgres, query); got != want {
		t.Fatalf("rebound SQL = %q, want %q", got, want)
	}
	if Rebind(DialectSQLite, query) != query {
		t.Fatal("SQLite query changed")
	}
}

func TestBatchParameters(t *testing.T) {
	ids := NormalizeBatchIDs([]string{" a ", "", "b", "a", " c", " "})
	chunks := ChunkStrings(ids, 2)
	if !reflect.DeepEqual(chunks, [][]string{{"a", "b"}, {"c"}}) || len(ChunkStrings(nil, 0)) != 0 || len(ChunkStrings(ids, 0)) != 1 {
		t.Fatalf("unexpected batches %v", chunks)
	}
	if InPlaceholders(3) != "?,?,?" || InPlaceholders(0) != "" || InPlaceholdersFrom(DialectPostgres, 9, 3) != "$9,$10,$11" || InPlaceholdersFrom(DialectPostgres, 1, -1) != "" {
		t.Fatal("incorrect IN parameters")
	}
}

func TestKeysetCursor(t *testing.T) {
	const key, id = "東京|\x00\n", "same-time:a/b+"
	gotKey, gotID, err := DecodeKeysetCursor(EncodeKeysetCursor(key, id))
	if err != nil || gotKey != key || gotID != id {
		t.Fatalf("cursor = %q, %q, %v", gotKey, gotID, err)
	}
	for _, raw := range []string{"", `["one"]`, `["k",""]`, `[null,"id"]`, `["k","id",1]`} {
		if _, _, err := DecodeKeysetCursor(base64.RawURLEncoding.EncodeToString([]byte(raw))); err == nil {
			t.Errorf("accepted invalid pair %q", raw)
		}
	}
}
