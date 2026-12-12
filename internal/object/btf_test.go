package object

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/kyleseneker/tinybpf/internal/testutil"
)

// sameID is the typeID of relocateBTFTypes that leaves each reference as it is.
func sameID(id btf.TypeID) btf.TypeID { return id }

func TestRelocateBTFTypes(t *testing.T) {
	i32 := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	point := &btf.Struct{Name: "point", Size: 8, Members: []btf.Member{{Name: "x", Type: i32}, {Name: "y", Type: i32, Offset: 32}}}
	tests := []struct {
		name string
		typ  btf.Type
	}{
		{"int", i32},
		{"pointer", &btf.Pointer{Target: i32}},
		{"array", &btf.Array{Index: i32, Type: i32, Nelems: 4}},
		{"struct", point},
		{"union", &btf.Union{Name: "u", Size: 4, Members: []btf.Member{{Name: "a", Type: i32}}}},
		{"enum", &btf.Enum{Name: "e", Size: 4, Values: []btf.EnumValue{{Name: "A", Value: 1}, {Name: "B", Value: 2}}}},
		{"enum64", &btf.Enum{Name: "e64", Size: 8, Values: []btf.EnumValue{{Name: "BIG", Value: 1 << 40}}}},
		{"forward declaration", &btf.Fwd{Name: "opaque"}},
		{"typedef", &btf.Typedef{Name: "pid_t", Type: i32}},
		{"volatile", &btf.Volatile{Type: i32}},
		{"const", &btf.Const{Type: i32}},
		{"restrict", &btf.Restrict{Type: &btf.Pointer{Target: i32}}},
		{"function", &btf.Func{Name: "f", Linkage: btf.GlobalFunc, Type: &btf.FuncProto{
			Return: i32, Params: []btf.FuncParam{{Name: "p", Type: &btf.Pointer{Target: point}}}}}},
		{"variable", &btf.Var{Name: "v", Type: i32, Linkage: btf.GlobalVar}},
		{"data section", &btf.Datasec{Name: ".data", Size: 4, Vars: []btf.VarSecinfo{{Type: &btf.Var{Name: "w", Type: i32}, Size: 4}}}},
		{"float", &btf.Float{Name: "double", Size: 8}},
		{"declaration tag", &btf.Typedef{Name: "tagged", Type: i32, Tags: []string{"tag"}}},
		{"type tag", &btf.Pointer{Target: &btf.TypeTag{Value: "user", Type: i32}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Splice the type's records after another BTF's, as appendKfuncBTF does, and read it back.
			base, err := parseRawBTF(testutil.BTF(t, &btf.Typedef{Name: "base_a", Type: &btf.Int{Name: "base_int", Size: 2}}))
			if err != nil {
				t.Fatal(err)
			}
			records, err := relocateBTFTypes(bytes.Clone(base.types), base.order, sameID, 0)
			if err != nil {
				t.Fatal(err)
			}
			count := len(records)
			add, err := parseRawBTF(testutil.BTF(t, tt.typ))
			if err != nil {
				t.Fatal(err)
			}
			types := bytes.Clone(add.types)
			after := func(id btf.TypeID) btf.TypeID { return id + btf.TypeID(count) }
			if _, err := relocateBTFTypes(types, add.order, after, uint32(len(base.strings))); err != nil {
				t.Fatal(err)
			}
			spliced := &rawBTF{order: base.order, header: base.header,
				types: append(bytes.Clone(base.types), types...), strings: append(bytes.Clone(base.strings), add.strings...)}
			encoded, err := spliced.encode()
			if err != nil {
				t.Fatal(err)
			}
			spec, err := btf.LoadSpecFromReader(bytes.NewReader(encoded))
			if err != nil {
				t.Fatalf("spliced BTF does not parse: %v", err)
			}
			want, err := btf.LoadSpecFromReader(bytes.NewReader(testutil.BTF(t, tt.typ)))
			if err != nil {
				t.Fatal(err)
			}
			if got, want := describeTypes(t, spec, count), describeTypes(t, want, 0); got != want {
				t.Errorf("spliced types:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

// describeTypes formats the types of spec after the first skip, with the types they refer to, to compare two.
func describeTypes(t *testing.T, spec *btf.Spec, skip int) string {
	t.Helper()
	var b strings.Builder
	i := 0
	for typ, err := range spec.All() {
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := typ.(*btf.Void); ok {
			continue
		}
		if i++; i > skip {
			fmt.Fprintf(&b, "%v\n", typ)
		}
	}
	return b.String()
}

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
		{"a pointer, which refers to a type", record(btfKindPtr, 0),
			[]btfRecord{{off: 0, kind: btfKindPtr, vlen: 1, refersToType: true}}, ""},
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
				if encoded, err := r.encode(); err != nil || !bytes.Equal(encoded, tt.raw) {
					t.Errorf("encode does not give back the section it parsed: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("parseRawBTF error = %v, want one containing %q", err, tt.wantErr)
			}
		})
	}
}
