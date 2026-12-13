package object

import (
	"bytes"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

func TestBTFRecords(t *testing.T) {
	record := func(kind uint32, extra int) []byte {
		b := make([]byte, 12+extra)
		binary.LittleEndian.PutUint32(b[4:], kind<<24|1)
		return b
	}
	tests := []struct {
		name    string
		types   []byte
		want    []btfRecord
		wantErr string
	}{
		{"none", nil, nil, ""},
		{"an int and a struct of one member", append(record(btfKindInt, 4), record(btfKindStruct, 12)...),
			[]btfRecord{{off: 0, kind: btfKindInt, vlen: 1, extra: 4}, {off: 16, kind: btfKindStruct, vlen: 1, extra: 12}}, ""},
		{"a pointer, with no data", record(btfKindPtr, 0), []btfRecord{{off: 0, kind: btfKindPtr, vlen: 1}}, ""},
		{"unknown kind", record(31, 0), nil, "BTF type 1 has unknown kind 31"},
		{"truncated common fields", append(record(btfKindPtr, 0), 0, 0, 0, 0), nil, "BTF type 2 is truncated"},
		{"truncated data", record(btfKindInt, 0), nil, "BTF type 1 is truncated"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := btfRecords(tt.types, binary.LittleEndian)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("btfRecords error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || !slices.Equal(got, tt.want) {
				t.Errorf("btfRecords = %+v, %v; want %+v", got, err, tt.want)
			}
		})
	}
}

func TestParseRawBTF(t *testing.T) {
	good := testutil.BTF(t, &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed})
	bad := func(edit func([]byte)) []byte {
		b := bytes.Clone(good)
		edit(b)
		return b
	}
	tests := []struct {
		name    string
		raw     []byte
		wantErr string
	}{
		{"valid", good, ""},
		{"shorter than the header", good[:10], "shorter than its header"},
		{"no magic", bad(func(b []byte) { b[0] = 0 }), "no magic number"},
		{"string section past the end", bad(func(b []byte) { binary.LittleEndian.PutUint32(b[20:], 1<<20) }), "sections outside it"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r, err := parseRawBTF(tt.raw)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				if got := append(slices.Clone(r.types), r.strings...); !bytes.Equal(got, tt.raw[btfHeaderLen:]) {
					t.Errorf("types and strings = %x, want the section's after its header, %x", got, tt.raw[btfHeaderLen:])
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseRawBTF error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}
