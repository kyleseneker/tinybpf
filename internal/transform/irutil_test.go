package transform

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/bpf"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestIsRuntimeFunc(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"main", true},
		{"__dynamic_loader", true},
		{"tinygo_signal_handler", true},
		{"runtime.runMain", true},
		{"internal/task.start", true},
		{"my_program", false},
		{"handle_connect", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isRuntimeFunc(tt.name); got != tt.want {
			t.Errorf("isRuntimeFunc(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestIsRuntimeGlobal(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"runtime.scheduler", true},
		{"internal/task.state", true},
		{"reflect.typemap", true},
		{"llvm.used", true},
		{"main.events", false},
		{"my_global", false},
		{"", false},
	}
	for _, tt := range tests {
		if got := isRuntimeGlobal(tt.name); got != tt.want {
			t.Errorf("isRuntimeGlobal(%q) = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestFindSSADef(t *testing.T) {
	blocks := []*ir.BasicBlock{
		{
			Label: "entry",
			Instructions: []*ir.Instruction{
				ir.ParseInstruction("  %0 = alloca i32"),
				ir.ParseInstruction("  %1 = load i32, ptr %0"),
			},
		},
		{
			Label: "body",
			Instructions: []*ir.Instruction{
				ir.ParseInstruction("  %2 = add i32 %1, 1"),
				ir.ParseInstruction("  store i32 %2, ptr %0"),
			},
		},
	}
	tests := []struct {
		name    string
		ssaName string
		wantRaw string
	}{
		{"first block", "%0", "%0 = alloca i32"},
		{"later block", "%2", "%2 = add i32 %1, 1"},
		{"not defined", "%99", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ""
			if inst := findSSADef(blocks, tt.ssaName); inst != nil {
				got = inst.String()
			}
			if got != tt.wantRaw {
				t.Errorf("findSSADef(_, %q) = %q, want %q", tt.ssaName, got, tt.wantRaw)
			}
		})
	}
}

func TestIsRuntimeFuncInModule(t *testing.T) {
	src := `define double @fminimum(double %x, double %y) local_unnamed_addr #4 !dbg !1 {
  ret double %x
}
define noundef i32 @handle_connect(ptr %ctx) local_unnamed_addr #5 !dbg !2 {
  ret i32 0
}
define i32 @nodebug(ptr %ctx) {
  ret i32 0
}
!1 = distinct !DISubprogram(name: "runtime.fminimum", linkageName: "fminimum", spFlags: DISPFlagDefinition)
!2 = distinct !DISubprogram(name: "main.handle_connect", linkageName: "handle_connect", spFlags: DISPFlagDefinition)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"fminimum": true, "handle_connect": false, "nodebug": false}
	for _, fn := range m.Functions {
		if got := isRuntimeFuncInModule(m, fn); got != want[fn.Name] {
			t.Errorf("isRuntimeFuncInModule(%s) = %v, want %v", fn.Name, got, want[fn.Name])
		}
	}
}

func TestIsMapType(t *testing.T) {
	tests := []struct {
		t    string
		want bool
	}{
		{`%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.ProgArray"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, github.com/kyleseneker/tinybpf/bpf.MapDef]"`, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.PtRegs"`, false},
		{`%main.Map`, false},
		{`%main.MapDef`, false},
		{`%main.bpfMapDef`, false},
		{`[2 x %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"]`, false},
		{`{ %"github.com/kyleseneker/tinybpf/bpf.MapDef", i32 }`, false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := isMapType(tt.t); got != tt.want {
				t.Errorf("isMapType(%q) = %v, want %v", tt.t, got, tt.want)
			}
		})
	}
}

func TestIsGenericInstance(t *testing.T) {
	tests := []struct {
		t      string
		prefix string
		want   bool
	}{
		{`%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]"`, bpfPackageMapPrefix, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, main.inner]"`, bpfPackageMapOfMapsPrefix, true},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapOfMaps[uint32, main.inner]"`, bpfPackageMapPrefix, false},
		{`%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, bpfPackageMapPrefix, false},
		{`[2 x %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, uint64]"]`, bpfPackageMapPrefix, false},
	}
	for _, tt := range tests {
		t.Run(tt.t, func(t *testing.T) {
			if got := isGenericInstance(tt.t, tt.prefix); got != tt.want {
				t.Errorf("isGenericInstance(%q, %q) = %v, want %v", tt.t, tt.prefix, got, tt.want)
			}
		})
	}
}

func TestSliceBacking(t *testing.T) {
	backing := &ir.Global{Name: "main$alloc", Type: "[2 x ptr]", Initializer: "[ptr null, ptr @main.in1]"}
	globals := map[string]*ir.Global{"main$alloc": backing}
	tests := []struct {
		name    string
		init    string
		field   int
		want    *ir.Global
		wantN   int
		wantErr string
	}{
		{"slice", `{ i32 1, { ptr, i64, i64 } { ptr @"main$alloc", i64 2, i64 2 } }`, 1, backing, 2, ""},
		{"nil slice", `{ i32 1, { ptr, i64, i64 } zeroinitializer }`, 1, nil, 0, ""},
		{"struct of zeros", "zeroinitializer", 1, nil, 0, ""},
		{"empty slice", `{ i32 1, { ptr, i64, i64 } { ptr @"main$alloc", i64 0, i64 0 } }`, 1, nil, 0, ""},
		{"not a struct", "42", 1, nil, 0, "is not a struct"},
		{"field past the struct", `{ i32 1 }`, 1, nil, 0, "has 1 fields"},
		{"field that is not a slice", `{ i32 1, i32 2 }`, 1, nil, 0, "is not a slice"},
		{"length that is not a constant", `{ i32 1, { ptr, i64, i64 } { ptr @"main$alloc", i64 %n, i64 2 } }`, 1, nil, 0,
			"no constant length"},
		{"elements that are not a global", `{ i32 1, { ptr, i64, i64 } { ptr @missing, i64 1, i64 1 } }`, 1, nil, 0,
			"are not a global"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, n, err := sliceBacking(&ir.Global{Initializer: tt.init}, tt.field, globals)
			if (err != nil) != (tt.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("sliceBacking() error = %v, want one containing %q", err, tt.wantErr)
			}
			if got != tt.want || n != tt.wantN {
				t.Errorf("sliceBacking() = %v, %d, want %v, %d", got, n, tt.want, tt.wantN)
			}
		})
	}
}

func TestPointerWords(t *testing.T) {
	tests := []struct {
		name, typ, val string
		want           []string
		wantErr        string
	}{
		{"pointer", "ptr", "@f", []string{"@f"}, ""},
		{"null pointer", "ptr", "null", []string{"null"}, ""},
		{"array of pointers", "[2 x ptr]", "[ptr null, ptr @main.in1]", []string{"null", "@main.in1"}, ""},
		{"array of TinyGo's function values, each a context and a function", "[2 x { ptr, ptr }]",
			"[{ ptr, ptr } zeroinitializer, { ptr, ptr } { ptr null, ptr @main.parse }]",
			[]string{"null", "null", "null", "@main.parse"}, ""},
		{"zero array", "[2 x { ptr, ptr }]", "zeroinitializer", []string{"null", "null", "null", "null"}, ""},
		{"zero struct", "{ ptr, [2 x ptr] }", "zeroinitializer", []string{"null", "null", "null"}, ""},
		{"quoted symbol", "[1 x ptr]", `[ptr @"main$string"]`, []string{`@"main$string"`}, ""},
		{"integer", "[1 x i64]", "[i64 7]", nil, "is not a pointer"},
		{"pointer that is not to a symbol", "ptr", "inttoptr (i64 2 to ptr)", nil, "not a pointer to a symbol"},
		{"array type without a count", "[ptr]", "[ptr null]", nil, "is not a type"},
		{"packed struct", "<{ ptr, ptr }>", "<{ ptr null, ptr @f }>", []string{"null", "@f"}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pointerWords(tt.typ, tt.val)
			if (err != nil) != (tt.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("pointerWords() error = %v, want one containing %q", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("pointerWords() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestZeroPointerWords(t *testing.T) {
	tests := []struct {
		typ     string
		want    []string
		wantErr bool
	}{
		{"ptr", []string{"null"}, false},
		{"[2 x ptr]", []string{"null", "null"}, false},
		{"[2 x { ptr, ptr }]", []string{"null", "null", "null", "null"}, false},
		{"<{ ptr, [2 x ptr] }>", []string{"null", "null", "null"}, false},
		{"[0 x ptr]", []string{}, false},
		{"[2 x i64]", nil, true},
		{"%main.named", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.typ, func(t *testing.T) {
			got, err := zeroPointerWords(mustParseType(t, tt.typ))
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Errorf("zeroPointerWords(%s) = %q, %v, want %q, error %v", tt.typ, got, err, tt.want, tt.wantErr)
			}
		})
	}
}

func TestAggregatePointerWords(t *testing.T) {
	tests := []struct {
		name, val, open, closing string
		want                     []string
		wantErr                  bool
	}{
		{"array", "[ptr @a, ptr null]", "[", "]", []string{"@a", "null"}, false},
		{"struct", "{ ptr null, ptr @f }", "{", "}", []string{"null", "@f"}, false},
		{"nested", "[{ ptr, ptr } { ptr null, ptr @f }]", "[", "]", []string{"null", "@f"}, false},
		{"not between the delimiters", "{ ptr @a }", "[", "]", nil, true},
		{"element that is not a pointer", "[i32 1]", "[", "]", nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := aggregatePointerWords(tt.val, tt.open, tt.closing)
			if (err != nil) != tt.wantErr || !slices.Equal(got, tt.want) {
				t.Errorf("aggregatePointerWords() = %q, %v, want %q, error %v", got, err, tt.want, tt.wantErr)
			}
		})
	}
}

// goNames returns the Go field names of fields, as the transform reads them at their indexes in a struct.
func goNames(fields []mapFieldInfo) map[int]string {
	names := make(map[int]string, len(fields))
	for i, f := range fields {
		names[i] = f.goName
	}
	return names
}

// TestBPFPackageLayout checks the bpf package's types against the names and field indexes the transform reads them
// by, so that a change to one of the types fails here, not in a build that reads the wrong field.
func TestBPFPackageLayout(t *testing.T) {
	withInner := goNames(typedMapFields)
	withInner[mapOfMapsInnerField] = "Inner"
	withInner[mapOfMapsValuesField] = "Values"
	tests := []struct {
		name   string
		typ    reflect.Type
		irName string         // the transform's IR name for the type, or the prefix of its instances'
		fields map[int]string // the field at each index the transform reads
		ints   int            // the leading uint32 fields, which the transform reads as i32
		count  int            // the fields the transform requires
	}{
		{
			name:   "MapDef",
			typ:    reflect.TypeFor[bpf.MapDef](),
			irName: bpfPackageMapDef,
			fields: goNames(mapFields),
			ints:   len(mapFields),
			count:  len(mapFields),
		},
		{
			name:   "Map",
			typ:    reflect.TypeFor[bpf.Map[uint32, uint64]](),
			irName: bpfPackageMapPrefix,
			fields: goNames(typedMapFields),
			ints:   len(typedMapFields),
			count:  len(typedMapFields) + 2,
		},
		{
			name:   "ProgArray",
			typ:    reflect.TypeFor[bpf.ProgArray](),
			irName: bpfPackageProgArray,
			fields: map[int]string{0: "MaxEntries", 1: "Pinning", progArraysField: "Programs"},
			ints:   2,
			count:  progArraysField + 1,
		},
		{
			name:   "MapOfMaps",
			typ:    reflect.TypeFor[bpf.MapOfMaps[uint32, bpf.Map[uint32, uint64]]](),
			irName: bpfPackageMapOfMapsPrefix,
			fields: withInner,
			ints:   len(typedMapFields),
			count:  mapOfMapsFields,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if name := `%"` + tt.typ.PkgPath() + "." + tt.typ.Name() + `"`; !strings.HasPrefix(name, tt.irName) {
				t.Errorf("IR name %s, want one starting %s", name, tt.irName)
			}
			if n := tt.typ.NumField(); n != tt.count {
				t.Errorf("%d fields, want %d", n, tt.count)
			}
			for i, want := range tt.fields {
				if i >= tt.typ.NumField() || tt.typ.Field(i).Name != want {
					t.Errorf("field %d isn't %s", i, want)
				}
			}
			for i := range tt.ints {
				if f := tt.typ.Field(i); f.Type.Kind() != reflect.Uint32 {
					t.Errorf("field %d, %s, is %s, want uint32", i, f.Name, f.Type)
				}
			}
		})
	}
}

func TestBuildModuleIdentRefs(t *testing.T) {
	tests := []struct {
		name     string
		entries  []ir.TopLevelEntry
		wantRefs map[string]int
	}{
		{
			name: "tracks global and function references",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Global: &ir.Global{Name: "my_global", Linkage: "global", Type: "i32", Initializer: "42"}},
				{Kind: ir.TopFunction, Function: &ir.Function{
					Name: "my_func", RetType: "i32", Params: "ptr %ctx",
					Blocks: []*ir.BasicBlock{{Label: "entry", Instructions: []*ir.Instruction{
						ir.ParseInstruction("  %0 = load i32, ptr @my_global"),
					}}},
				}},
			},
			wantRefs: map[string]int{"my_global": 2, "my_func": 1},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			refs := buildModuleIdentRefs(m)
			for ident, wantCount := range tt.wantRefs {
				if len(refs[ident]) != wantCount {
					t.Errorf("%s referenced in %d entries, want %d", ident, len(refs[ident]), wantCount)
				}
			}
		})
	}
}

func TestIdentReferencedElsewhere(t *testing.T) {
	tests := []struct {
		name   string
		refs   map[string][]int
		ident  string
		defIdx int
		want   bool
	}{
		{"referenced elsewhere", map[string][]int{"@foo": {0, 3}}, "@foo", 0, true},
		{"only self-reference", map[string][]int{"@foo": {2}}, "@foo", 2, false},
		{"no references", map[string][]int{}, "@foo", 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := identReferencedElsewhere(tt.refs, tt.ident, tt.defIdx); got != tt.want {
				t.Errorf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPhiIncoming(t *testing.T) {
	tests := []struct {
		operands string
		wantType string
		want     []string
		wantOK   bool
	}{
		{"i64 [ %a, %entry ], [ 0, %loop ]", "i64", []string{"%a", "0"}, true},
		{"i64 [ %a, %entry ]", "i64", []string{"%a"}, true},
		{"ptr [ @counts, %entry ], [ %m, %loop ]", "ptr", []string{"@counts", "%m"}, true},
		{"i64 [ add (i64 ptrtoint (ptr @x to i64), i64 4), %entry ]", "i64",
			[]string{"add (i64 ptrtoint (ptr @x to i64), i64 4)"}, true},
		{"i64 %a, %entry", "", nil, false},
		{"i64 ", "", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.operands, func(t *testing.T) {
			typ, got, ok := phiIncoming(tt.operands)
			if typ != tt.wantType || !slices.Equal(got, tt.want) || ok != tt.wantOK {
				t.Errorf("phiIncoming(%q) = %q, %q, %v, want %q, %q, %v", tt.operands, typ, got, ok, tt.wantType, tt.want,
					tt.wantOK)
			}
		})
	}
}
