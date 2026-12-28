package transform

import (
	"slices"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestIRLayoutScalars(t *testing.T) {
	tests := []struct {
		in      string
		n, size int
	}{
		{"i32", 1, 4},
		{"ptr", 1, 8},
		{"[16 x i8]", 16, 16},
		{"{ i8, i32 }", 2, 5},
		{"{ i32, [3 x { i8, i64 }] }", 7, 31},
		{"%event", 3, 13},
		{"[2 x %event]", 6, 26},
		{"%unknown", 0, 0},
		{"{}", 0, 0},
	}
	event, err := ir.ParseType("{ i64, i8, i32 }")
	if err != nil {
		t.Fatal(err)
	}
	l := irLayout{named: map[string]*ir.Type{"%event": event}}
	for _, tt := range tests {
		typ, err := ir.ParseType(tt.in)
		if err != nil {
			t.Fatal(err)
		}
		if n, size := l.scalars(typ); n != tt.n || size != tt.size {
			t.Errorf("scalars(%q) = %d, %d, want %d, %d", tt.in, n, size, tt.n, tt.size)
		}
	}
}

func TestIRLayoutSize(t *testing.T) {
	tests := []struct {
		in      string
		want    int
		wantErr bool
	}{
		{"i8", 1, false},
		{"i16", 2, false},
		{"i32", 4, false},
		{"i64", 8, false},
		{"ptr", 8, false},
		{"[16 x i8]", 16, false},
		{"[4 x i32]", 16, false},
		{"i1", 1, false},
		{"float", 4, false},
		{"double", 8, false},
		{"[4 x float]", 16, false},
		{"{ ptr, ptr }", 16, false},
		{"{ i8, i32 }", 8, false},
		{"{ i64, i8 }", 16, false},
		{"{ i32, [3 x i8] }", 8, false},
		{"{ i8, { ptr, ptr } }", 24, false},
		{"<{ i8, i32 }>", 5, false},
		{"{ i8, <{ i8, i32 }> }", 6, false},
		{"{ i8, half }", 0, true},
		{"<2 x i32>", 0, true},
		{"half", 0, true},
		{"[bad]", 0, true},
		{"[abc x i8]", 0, true},
	}
	for _, tt := range tests {
		typ, err := ir.ParseType(tt.in)
		got := 0
		if err == nil {
			got, err = (irLayout{}).size(typ)
		}
		if (err != nil) != tt.wantErr {
			t.Errorf("size(%q) error = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if got != tt.want {
			t.Errorf("size(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

func TestIRLayout(t *testing.T) {
	layout := irLayout{named: map[string]*ir.Type{
		"%main.inner":  mustParseType(t, "{ i32, i16, [16 x i8] }"),
		"%main.outer":  mustParseType(t, "{ %main.inner, i64 }"),
		"%main.packed": mustParseType(t, "<{ i8, i64 }>"),
		"%main.alias":  mustParseType(t, "%main.inner"),
	}}
	tests := []struct {
		name      string
		typ       string
		wantSize  int
		wantAlign int
		wantErr   bool
	}{
		{"named struct", "%main.inner", 24, 4, false},
		{"named struct holding a named struct", "%main.outer", 32, 8, false},
		{"literal struct holding a named struct", "{ i8, %main.inner }", 28, 4, false},
		{"array of a named struct", "[2 x %main.inner]", 48, 4, false},
		{"named packed struct", "%main.packed", 9, 1, false},
		{"named type naming another", "%main.alias", 24, 4, false},
		{"unknown named type", "%main.missing", 0, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			typ := mustParseType(t, tt.typ)
			size, err := layout.size(typ)
			if (err != nil) != tt.wantErr {
				t.Fatalf("size(%q) error = %v, wantErr %v", tt.typ, err, tt.wantErr)
			}
			if size != tt.wantSize {
				t.Errorf("size(%q) = %d, want %d", tt.typ, size, tt.wantSize)
			}
			if align := layout.align(typ); align != tt.wantAlign {
				t.Errorf("align(%q) = %d, want %d", tt.typ, align, tt.wantAlign)
			}
		})
	}
}

func TestIRLayoutAlign(t *testing.T) {
	tests := []struct {
		name string
		typ  string
		want int
	}{
		{"i8", "i8", 1},
		{"i16", "i16", 2},
		{"i32", "i32", 4},
		{"i64", "i64", 8},
		{"ptr", "ptr", 8},
		{"array of i32", "[4 x i32]", 4},
		{"array of i8", "[16 x i8]", 1},
		{"float", "float", 4},
		{"function value", "{ ptr, ptr }", 8},
		{"struct of small fields", "{ i8, i16 }", 2},
		{"packed struct", "<{ i8, i64 }>", 1},
		{"array of a packed struct", "[2 x <{ i32 }>]", 1},
		{"unknown type", "half", 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := (irLayout{}).align(mustParseType(t, tt.typ)); got != tt.want {
				t.Errorf("align(%q) = %d, want %d", tt.typ, got, tt.want)
			}
		})
	}
}

func TestIRLayoutFieldOffsets(t *testing.T) {
	tests := []struct {
		name    string
		typ     string
		want    []int
		wantErr bool
	}{
		{
			name: "uniform i32 no padding",
			typ:  "{ i32, i32, i32 }",
			want: []int{0, 4, 8},
		},
		{
			name: "i8 then i64 needs padding",
			typ:  "{ i8, i64 }",
			want: []int{0, 8},
		},
		{
			name: "i32 then i64 needs padding",
			typ:  "{ i32, i64 }",
			want: []int{0, 8},
		},
		{
			name: "i64 then i8 no padding",
			typ:  "{ i64, i8 }",
			want: []int{0, 8},
		},
		{
			name: "i8 i16 i32 i64 mixed alignment",
			typ:  "{ i8, i16, i32, i64 }",
			want: []int{0, 2, 4, 8},
		},
		{
			name: "packed fields are not aligned",
			typ:  "<{ i8, i16, i64 }>",
			want: []int{0, 1, 3},
		},
		{
			name: "single field",
			typ:  "{ i32 }",
			want: []int{0},
		},
		{
			name:    "unsupported type",
			typ:     "{ i8, x86_fp80 }",
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := (irLayout{}).fieldOffsets(mustParseType(t, tt.typ))
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("fieldOffsets(%s) = %v, want %v", tt.typ, got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("fieldOffsets(%s)[%d] = %d, want %d", tt.typ, i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestIRLayoutResolve(t *testing.T) {
	layout := irLayout{named: map[string]*ir.Type{
		"%main.inner": mustParseType(t, "{ i32 }"),
		"%main.alias": mustParseType(t, "%main.inner"),
	}}
	tests := []struct {
		typ    string
		want   string // "" for none
		wantOK bool
	}{
		{"i32", "i32", true},
		{"{ %main.inner }", "{ %main.inner }", true},
		{"%main.inner", "{ i32 }", true},
		{"%main.alias", "{ i32 }", true},
		{"%main.missing", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			got, ok := layout.resolve(mustParseType(t, tt.typ))
			gotStr := ""
			if got != nil {
				gotStr = got.String()
			}
			if gotStr != tt.want || ok != tt.wantOK {
				t.Errorf("resolve(%s) = %q, %v, want %q, %v", tt.typ, gotStr, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestIRLayoutStructFields(t *testing.T) {
	layout := irLayout{named: map[string]*ir.Type{"%main.inner": mustParseType(t, "{ i32, ptr }")}}
	tests := []struct {
		typ    string
		want   []string
		wantOK bool
	}{
		{"{ i8, i64 }", []string{"i8", "i64"}, true},
		{"<{ i8 }>", []string{"i8"}, true},
		{"%main.inner", []string{"i32", "ptr"}, true},
		{"%main.missing", nil, false},
		{"[2 x i32]", nil, false},
		{"i32 %x", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			fields, ok := layout.structFields(tt.typ)
			var got []string
			for _, f := range fields {
				got = append(got, f.String())
			}
			if !slices.Equal(got, tt.want) || ok != tt.wantOK {
				t.Errorf("structFields(%q) = %q, %v, want %q, %v", tt.typ, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestIRLayoutHoldsStruct(t *testing.T) {
	layout := irLayout{named: map[string]*ir.Type{"%main.inner": mustParseType(t, "{ i32, ptr }")}}
	tests := []struct {
		typ  string
		want bool
	}{
		{"{ i8, i64 }", true},
		{"%main.inner", true},
		{"[4 x [2 x %main.inner]]", true},
		{"[64 x i8]", false},
		{"ptr", false},
		{"%main.missing", false},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			if got := layout.holdsStruct(mustParseType(t, tt.typ)); got != tt.want {
				t.Errorf("holdsStruct(%s) = %v, want %v", tt.typ, got, tt.want)
			}
		})
	}
}

func TestIRLayoutCarriesPointer(t *testing.T) {
	layout := irLayout{named: map[string]*ir.Type{"%main.holder": mustParseType(t, "{ i32, ptr }")}}
	for typ, want := range map[string]bool{"ptr": true, "%main.holder": true, "{ i64, i32 }": false, "i64": false, "not a type": true} {
		if got := layout.carriesPointer(typ); got != want {
			t.Errorf("carriesPointer(%s) = %t, want %t", typ, got, want)
		}
	}
}

func TestIRLayoutHasPointer(t *testing.T) {
	layout := irLayout{named: map[string]*ir.Type{
		"%main.holder": mustParseType(t, "{ i32, ptr }"),
		"%main.stat":   mustParseType(t, "{ i64, [2 x i32] }"),
		"%main.both":   mustParseType(t, "{ %main.stat, [2 x %main.holder] }"),
	}}
	for typ, want := range map[string]bool{
		"ptr": true, "[2 x ptr]": true, "{ i64, { ptr, i64 } }": true, "%main.holder": true, "%main.both": true,
		"%main.missing": true, "i64": false, "[2 x [2 x i8]]": false, "%main.stat": false,
	} {
		if got := layout.hasPointer(mustParseType(t, typ)); got != want {
			t.Errorf("hasPointer(%s) = %t, want %t", typ, got, want)
		}
	}
}

func TestIRLayoutHoldsMap(t *testing.T) {
	const mapDef = `%"github.com/kyleseneker/tinybpf/bpf.MapDef"`
	layout := irLayout{named: map[string]*ir.Type{
		mapDef:         mustParseType(t, "{ i32, i32 }"),
		"%main.shards": mustParseType(t, "{ i64, [2 x "+mapDef+"] }"),
		"%main.flow":   mustParseType(t, "{ i32, i32 }"),
	}}
	for typ, want := range map[string]bool{
		mapDef: true, "[2 x " + mapDef + "]": true, "%main.shards": true, "{ i32, %main.shards }": true,
		"%main.flow": false, "[2 x %main.flow]": false, "%main.missing": false, "ptr": false,
	} {
		if got := layout.holdsMap(mustParseType(t, typ)); got != want {
			t.Errorf("holdsMap(%s) = %t, want %t", typ, got, want)
		}
	}
}

func TestIRLayoutConstantOffset(t *testing.T) {
	l := newIRLayout(&ir.Module{TypeDefs: []*ir.TypeDef{{Name: "%main.pair", Type: mustParseType(t, "{ i32, ptr, [2 x i16] }")}}})
	tests := []struct {
		gep    string
		want   int
		wantOK bool
	}{
		{"getelementptr i8, ptr %p, i64 12", 12, true},
		{"getelementptr i8, ptr %p, i64 -4", -4, true},
		{"getelementptr inbounds [3 x ptr], ptr %p, i32 0, i64 2", 16, true},
		{"getelementptr inbounds { ptr, i64 }, ptr %p, i32 0, i32 1", 8, true},
		{"getelementptr inbounds %main.pair, ptr %p, i32 1, i32 2, i64 1", 42, true},
		{"getelementptr inbounds [3 x ptr], ptr %p, i32 0, i64 %i", 0, false},
		{"getelementptr inbounds { ptr, i64 }, ptr %p, i32 0, i32 2", 0, false},
		{"getelementptr inbounds i64, ptr %p, i64 0, i64 1", 0, false},
		{"getelementptr inbounds %main.unknown, ptr %p, i64 1", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.gep, func(t *testing.T) {
			if got, ok := l.constantOffset(ir.ParseInstruction("  %q = " + tt.gep)); got != tt.want || ok != tt.wantOK {
				t.Errorf("constantOffset = %d, %v, want %d, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
