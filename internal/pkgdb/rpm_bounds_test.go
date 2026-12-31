package pkgdb

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestRPMSQLiteOverflowChainAndSchemaColumnCaps(t *testing.T) {
	const pageSize = 512
	for _, tc := range []struct{ chunks, local int }{
		{maxSQLiteOverflowPages, 39},
		{maxSQLiteOverflowPages + 1, 39},
		{5000, 100},
	} {
		pages := min(tc.chunks, maxVisitedPages+8)
		data := make([]byte, pages*pageSize)
		for p := 1; p < pages; p++ {
			binary.BigEndian.PutUint32(data[(p-1)*pageSize:], uint32(p+1))
		}
		r := sqliteReader{
			data: data, pageSize: pageSize, usableSize: pageSize,
			maxPage: uint32(pages), visited: map[uint32]struct{}{},
		}
		size := tc.local + tc.chunks*(pageSize-4)
		page := make([]byte, pageSize)
		var header [9]byte
		pos := len(header) - 1
		header[pos] = byte(size & 0x7f)
		for n := size >> 7; n > 0; n >>= 7 {
			pos--
			header[pos] = byte(n&0x7f) | 0x80
		}
		rowID := 8 + copy(page[8:], header[pos:])
		page[rowID] = 1
		binary.BigEndian.PutUint32(page[rowID+1+tc.local:], 1)
		payload, err := r.readTableCell(page, 8)
		if tc.chunks == maxSQLiteOverflowPages {
			if err != nil || len(payload) != size {
				t.Fatalf("at limit: payload length=%d, want %d, err=%v", len(payload), size, err)
			}
		} else if !errors.Is(err, errSQLiteOverflowLimit) {
			t.Fatalf("overflow chain of %d pages: %v, want overflow limit", tc.chunks, err)
		}
	}

	overColumns := bytes.Repeat([]byte{8}, maxSQLiteColumns+2)
	overColumns[0] = byte(len(overColumns))
	if _, err := parseSQLiteRecord(overColumns); err == nil || !strings.Contains(err.Error(), "column") {
		t.Fatalf("excessive column count error = %v", err)
	}
	makeSchema := func(cols, blobAt int) string {
		parts := make([]string, cols)
		for i := range parts {
			if i == blobAt {
				parts[i] = "blob BLOB"
			} else {
				parts[i] = fmt.Sprintf("c%d TEXT", i)
			}
		}
		return "CREATE TABLE Packages (" + strings.Join(parts, ", ") + ")"
	}
	if got, err := findSQLiteBlobColumn(makeSchema(maxSQLiteColumns, maxSQLiteColumns-1)); err != nil || got != maxSQLiteColumns-1 {
		t.Fatalf("schema at column limit blob index = %d err=%v, want %d", got, err, maxSQLiteColumns-1)
	}
	for _, column := range []int{0, maxSQLiteColumns} {
		if _, err := findSQLiteBlobColumn(makeSchema(maxSQLiteColumns+1, column)); !errors.Is(err, errSQLiteSchemaLimit) {
			t.Fatalf("over-column schema error = %v, want errSQLiteSchemaLimit", err)
		}
	}
	if got, err := findSQLiteBlobColumn("CREATE TABLE Packages (a DECIMAL(10,2), blob BLOB)"); err != nil || got != 1 {
		t.Fatalf("nested type comma blob index = %d err=%v, want 1", got, err)
	}
	for _, schema := range []string{"CREATE TABLE Packages", "CREATE TABLE Packages ()", "CREATE TABLE Packages (hnum INTEGER, , blob BLOB)"} {
		if _, err := findSQLiteBlobColumn(schema); !errors.Is(err, errSQLiteSchemaMalformed) {
			t.Fatalf("schema %q error = %v, want errSQLiteSchemaMalformed", schema, err)
		}
	}
}
