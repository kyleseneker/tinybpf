package transform

import (
	"errors"
	"maps"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestParseI32Initializer(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantLen int
		wantNil bool
	}{
		{"valid 5 fields", "i32 27, i32 0, i32 0, i32 16777216, i32 0", 5, false},
		{"valid 1 field", "i32 42", 1, false},
		{"per-cpu hash 5 fields", "i32 9, i32 4, i32 8, i32 1024, i32 0", 5, false},
		{"per-cpu array 5 fields", "i32 6, i32 0, i32 8, i32 256, i32 0", 5, false},
		{"lru hash 5 fields", "i32 9, i32 4, i32 8, i32 1024, i32 0", 5, false},
		{"prog array 5 fields", "i32 3, i32 4, i32 4, i32 8, i32 0", 5, false},
		{"array of maps 7 fields", "i32 12, i32 4, i32 4, i32 16, i32 0, i32 0, i32 0", 7, false},
		{"lpm trie 5 fields", "i32 11, i32 8, i32 8, i32 1024, i32 1", 5, false},
		{"malformed value", "i32 abc, i32 1", 0, true},
		{"empty string", "", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseI32Initializer(tt.input)
			if tt.wantNil {
				if got != nil {
					t.Fatalf("expected nil, got %v", got)
				}
				return
			}
			if len(got) != tt.wantLen {
				t.Fatalf("expected %d values, got %d: %v", tt.wantLen, len(got), got)
			}
		})
	}
}

func TestSanitizeBTFNamesModule(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "dots in name and linkageName; distinct and flags preserved",
			in: `!5 = distinct !DISubprogram(name: "main.handle", linkageName: "main.handle", ` +
				`spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)`,
			want: `!5 = distinct !DISubprogram(name: "main_handle", linkageName: "main_handle", ` +
				`spFlags: DISPFlagDefinition | DISPFlagOptimized, unit: !0)`,
		},
		{
			name: "no dot left untouched",
			in:   `!5 = !DISubprogram(name: "handle")`,
			want: `!5 = !DISubprogram(name: "handle")`,
		},
		{
			name: "multiple dots and a slash",
			in:   `!5 = !DISubprogram(name: "internal/task.start.func1")`,
			want: `!5 = !DISubprogram(name: "internal_task_start_func1")`,
		},
		{
			name: "method",
			in:   `!5 = distinct !DISubprogram(name: "(*main.ptRegs).parm2", spFlags: DISPFlagDefinition)`,
			want: `!5 = distinct !DISubprogram(name: "__main_ptRegs__parm2", spFlags: DISPFlagDefinition)`,
		},
		{
			name: "TinyGo string constant",
			in:   `!5 = distinct !DIGlobalVariable(name: "main$string.1", isLocal: true, isDefinition: true)`,
			want: `!5 = distinct !DIGlobalVariable(name: "main_string_1", isLocal: true, isDefinition: true)`,
		},
		{
			name: "pointer type loses name",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6)`,
		},
		{
			name: "pointer type without name untouched",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6)`,
		},
		{
			name: "type of package main, named as its source does",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.stat", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "stat", baseType: !6)`,
		},
		{
			name: "type of another package, qualified by its package's name",
			in:   `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/x/shared.Event", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "shared_Event", baseType: !6)`,
		},
		{
			name: "instance of a generic type",
			in: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Map[uint32, ` +
				`main.stat]", baseType: !6)`,
			want: `!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "bpf_Map_uint32__stat_", baseType: !6)`,
		},
		{
			name: "composite type",
			in:   `!5 = !DICompositeType(tag: DW_TAG_structure_type, name: "[]main.event", size: 192)`,
			want: `!5 = !DICompositeType(tag: DW_TAG_structure_type, name: "__event", size: 192)`,
		},
		{
			name: "basic type",
			in:   `!5 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)`,
			want: `!5 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)`,
		},
		{
			name: "variable keeps its package",
			in:   `!5 = distinct !DIGlobalVariable(name: "main.count", isLocal: false, isDefinition: true)`,
			want: `!5 = distinct !DIGlobalVariable(name: "main_count", isLocal: false, isDefinition: true)`,
		},
		{
			name: "non-type metadata ignored",
			in:   `!5 = !DIFile(filename: "a.b.go", directory: "x.y")`,
			want: `!5 = !DIFile(filename: "a.b.go", directory: "x.y")`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.in + "\n")
			if err != nil {
				t.Fatal(err)
			}
			sanitizeBTFNamesModule(m)
			if got := strings.TrimSpace(ir.Serialize(m)); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestSourceTypeName(t *testing.T) {
	tests := []struct {
		name string
		want string
	}{
		{"main.stat", "stat"},
		{"github.com/x/shared.Event", "shared.Event"},
		{"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stat]", "bpf.Map[uint32, stat]"},
		{"func(unsafe.Pointer) int32", "func(unsafe.Pointer) int32"},
		{"map[string]*main.event", "map[string]*event"},
		{"[5]uint32", "[5]uint32"},
		{"internal/task.Task", "task.Task"},
		{"gopkg.in/yaml.v3.Node", "yaml.v3.Node"},
		{"func(...int)", "func(...int)"},
		{"uint32", "uint32"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sourceTypeName(tt.name); got != tt.want {
				t.Errorf("sourceTypeName(%q) = %q, want %q", tt.name, got, tt.want)
			}
		})
	}
}

func TestStripStringDebugInfoModule(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "string constant",
			in:   `@"main$string" = internal unnamed_addr constant [4 x i8] c"%d\0A\00", align 1, !dbg !1`,
			want: `@"main$string" = internal unnamed_addr constant [4 x i8] c"%d\0A\00", align 1`,
		},
		{
			name: "numbered string constant",
			in:   `@"main$string.1" = internal unnamed_addr constant [3 x i8] c"x\0A\00", align 1, !dbg !3`,
			want: `@"main$string.1" = internal unnamed_addr constant [3 x i8] c"x\0A\00", align 1`,
		},
		{
			name: "variable keeps its debug info",
			in:   `@main.count = global i64 0, section ".bss", align 8, !dbg !5`,
			want: `@main.count = global i64 0, section ".bss", align 8, !dbg !5`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.in + "\n")
			if err != nil {
				t.Fatal(err)
			}
			stripStringDebugInfoModule(m)
			if got := strings.TrimSpace(ir.Serialize(m)); got != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestCollectMapRenames(t *testing.T) {
	mapEntry := func(name string) ir.TopLevelEntry {
		return ir.TopLevelEntry{Kind: ir.TopGlobal, Global: &ir.Global{Name: name, Section: ".maps"},
			Raw: "@" + ir.QuoteIdent(name) + ` = global %main.bpfMapDef section ".maps"`}
	}
	tests := []struct {
		name    string
		entries []ir.TopLevelEntry
		want    []mapRename
		wantErr []string
	}{
		{
			name:    "map global with prefix",
			entries: []ir.TopLevelEntry{mapEntry("main.events")},
			want:    []mapRename{{oldRef: "@main.events", newRef: "@events"}},
		},
		{
			name:    "no dot in name",
			entries: []ir.TopLevelEntry{mapEntry("events")},
		},
		{
			name: "not a maps section",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Global: &ir.Global{Name: "main.counter"}, Raw: `@main.counter = global i32 0`},
			},
		},
		{
			name:    "name ending in a dot",
			entries: []ir.TopLevelEntry{mapEntry("main.")},
		},
		{
			name:    "map of another package",
			entries: []ir.TopLevelEntry{mapEntry("example.com/sub/counts.Counts")},
			want:    []mapRename{{oldRef: `@"example.com/sub/counts.Counts"`, newRef: "@Counts"}},
		},
		{
			name:    "maps of two packages with one Go name",
			entries: []ir.TopLevelEntry{mapEntry("example.com/a.Counts"), mapEntry("example.com/b.Counts")},
			want:    []mapRename{{oldRef: `@"example.com/a.Counts"`, newRef: "@Counts"}},
			wantErr: []string{"map example.com/b.Counts and example.com/a.Counts would both be named Counts in the object"},
		},
		{
			name: "map with a function's name",
			entries: []ir.TopLevelEntry{
				mapEntry("main.handle_tp"),
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "handle_tp"}},
			},
			wantErr: []string{"map main.handle_tp and handle_tp would both be named handle_tp in the object"},
		},
		{
			name: "map with a removed function's name",
			entries: []ir.TopLevelEntry{
				mapEntry("main.handle_tp"),
				{Kind: ir.TopFunction, Function: &ir.Function{Name: "handle_tp", Removed: true}},
			},
			want: []mapRename{{oldRef: "@main.handle_tp", newRef: "@handle_tp"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, errs := collectMapRenames(&ir.Module{Entries: tt.entries})
			if !slices.Equal(got, tt.want) {
				t.Errorf("collectMapRenames() = %v, want %v", got, tt.want)
			}
			var gotErrs []string
			for _, err := range errs {
				gotErrs = append(gotErrs, err.Error())
			}
			if !slices.Equal(gotErrs, tt.wantErr) {
				t.Errorf("collectMapRenames() errors = %q, want %q", gotErrs, tt.wantErr)
			}
		})
	}
}

func TestSymbolNames(t *testing.T) {
	m, err := ir.Parse(`@main.x = global i32 0
@"example.com/pkg.y" = internal global i32 0

declare void @main.decl()

define void @prog() {
entry:
  ret void
}

define internal void @main.gone() {
entry:
  ret void
}
`)
	if err != nil {
		t.Fatal(err)
	}
	for _, fn := range m.Functions {
		fn.Removed = fn.Name == "main.gone"
	}
	want := map[string]string{"main.x": "main.x", "example.com/pkg.y": "example.com/pkg.y", "main.decl": "main.decl",
		"prog": "prog"}
	if got := symbolNames(m); !maps.Equal(got, want) {
		t.Errorf("symbolNames() = %v, want %v", got, want)
	}
}

func TestGoName(t *testing.T) {
	tests := []struct {
		sym  string
		want string
	}{
		{"main.events", "events"},
		{"example.com/sub/counts.Counts", "Counts"},
		{"example.com/sub/v2.Counts", "Counts"},
		{"events", "events"},
		{"main.", ""},
	}
	for _, tt := range tests {
		t.Run(tt.sym, func(t *testing.T) {
			if got := goName(tt.sym); got != tt.want {
				t.Errorf("goName(%q) = %q, want %q", tt.sym, got, tt.want)
			}
		})
	}
}

func TestApplyRenames(t *testing.T) {
	tests := []struct {
		name        string
		entryRaw    string
		global      *ir.Global
		funcRaw     string
		bodyRaw     []string
		renames     []mapRename
		wantInEntry string
		wantInit    string
		wantName    string
		wantAbsent  string
	}{
		{
			name:        "renames refs in entries, function, and body",
			entryRaw:    `@main.events = global i32 0`,
			funcRaw:     "define i32 @f(ptr @main.events) {",
			bodyRaw:     []string{"  store ptr @main.events, ptr %0"},
			renames:     []mapRename{{oldRef: "@main.events", newRef: "@events"}},
			wantInEntry: "@events",
			wantAbsent:  "@main.events",
		},
		{
			name:     "renames refs in the initializer of a global written from its fields",
			entryRaw: `@"main$alloc" = internal global [2 x ptr] [ptr null, ptr @main.inner], section ".data"`,
			global: &ir.Global{Name: "main$alloc", Linkage: "internal global", Type: "[2 x ptr]",
				Initializer: "[ptr null, ptr @main.inner]", Section: ".data", Modified: true},
			funcRaw:     "define i32 @f() {",
			bodyRaw:     []string{"  ret i32 0"},
			renames:     []mapRename{{oldRef: "@main.inner", newRef: "@inner"}},
			wantInEntry: "ptr @inner]",
			wantInit:    "[ptr null, ptr @inner]",
			wantName:    "main$alloc",
			wantAbsent:  "@main.inner",
		},
		{
			name:        "renames a quoted global and its references",
			entryRaw:    `@"example.com/sub/counts.Counts" = global i32 0, section ".maps"`,
			global:      &ir.Global{Name: "example.com/sub/counts.Counts", Linkage: "global", Type: "i32", Initializer: "0"},
			funcRaw:     "define i32 @f() {",
			bodyRaw:     []string{`  %0 = load i32, ptr @"example.com/sub/counts.Counts", align 4`},
			renames:     []mapRename{{oldRef: `@"example.com/sub/counts.Counts"`, newRef: "@Counts"}},
			wantInEntry: "@Counts = global",
			wantInit:    "0",
			wantName:    "Counts",
			wantAbsent:  "example.com/sub/counts.Counts",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &ir.Function{
				Raw:     tt.funcRaw,
				BodyRaw: tt.bodyRaw,
			}
			m := &ir.Module{
				Entries: []ir.TopLevelEntry{
					{Kind: ir.TopGlobal, Raw: tt.entryRaw, Global: tt.global},
					{Kind: ir.TopFunction, Function: fn, Raw: fn.Raw},
				},
			}
			applyRenames(m, tt.renames)

			if !strings.Contains(m.Entries[0].Raw, tt.wantInEntry) {
				t.Error("entry raw not renamed")
			}
			if tt.global != nil && tt.global.Initializer != tt.wantInit {
				t.Errorf("initializer = %q, want %q", tt.global.Initializer, tt.wantInit)
			}
			if tt.global != nil && tt.global.Name != tt.wantName {
				t.Errorf("name = %q, want %q", tt.global.Name, tt.wantName)
			}
			if strings.Contains(fn.Raw, tt.wantAbsent) {
				t.Error("function raw not renamed")
			}
			if len(fn.Blocks) == 0 {
				t.Fatal("expected blocks to be populated")
			}
			for _, block := range fn.Blocks {
				for _, inst := range block.Instructions {
					if strings.Contains(inst.Raw, tt.wantAbsent) {
						t.Error("instruction body not renamed")
					}
				}
			}
		})
	}
}

func TestMapBTFPassModule(t *testing.T) {
	tests := []struct {
		name    string
		module  *ir.Module
		wantErr string
	}{
		{
			name:   "empty module",
			module: &ir.Module{},
		},
		{
			name: "map whose bpfMapDef type has too few fields",
			module: &ir.Module{
				TypeDefs: []*ir.TypeDef{{Name: "%main.bpfMapDef", Fields: []string{"i32"}, Raw: "%main.bpfMapDef = type { i32 }"}},
				Entries: []ir.TopLevelEntry{{Kind: ir.TopGlobal,
					Global: &ir.Global{Name: "m", Type: "%main.bpfMapDef", Initializer: "zeroinitializer", Section: ".maps"}}},
			},
			wantErr: `map "m": its type %main.bpfMapDef has 1 fields, want 5 to 7`,
		},
		{
			name: "maps of two packages with one Go name",
			module: &ir.Module{Entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal, Global: &ir.Global{Name: "example.com/a.Counts", Section: ".maps"}},
				{Kind: ir.TopGlobal, Global: &ir.Global{Name: "example.com/b.Counts", Section: ".maps"}},
			}},
			wantErr: "would both be named Counts in the object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := mapBTFPassModule(tt.module)
			if tt.wantErr == "" && err != nil || tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("mapBTFPassModule() error = %v, want %q", err, tt.wantErr)
			}
		})
	}
}

func TestCollectMapDefs(t *testing.T) {
	const types = "%main.bpfMapDef = type { i32, i32, i32, i32, i32 }\n" +
		`%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }` + "\n" +
		"%main.MybpfMapDef = type { i32, i32, i32, i32, i32 }\n" +
		"%other.bpfMapDef = type { i32, i32 }\n"
	tests := []struct {
		name      string
		globals   string
		want      map[string][]int // each map's field values, by name
		wantErrs  int
		wantError string
	}{
		{
			name: "each map has its own type's fields",
			globals: `@a = global %main.bpfMapDef { i32 1, i32 4, i32 8, i32 16, i32 0 }, section ".maps", align 4` + "\n" +
				`@b = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 2, i32 4, i32 8, i32 16, i32 0, i32 1 }, section ".maps", align 4`,
			want: map[string][]int{"a": {1, 4, 8, 16, 0}, "b": {2, 4, 8, 16, 0, 1}},
		},
		{
			name:    "type whose name only ends in bpfMapDef",
			globals: `@config = global %main.MybpfMapDef { i32 1, i32 2, i32 3, i32 4, i32 5 }, section ".data", align 4`,
			want:    map[string][]int{},
		},
		{
			name:    "no maps",
			globals: `@x = global i32 0`,
			want:    map[string][]int{},
		},
		{
			name: "each malformed map is an error",
			globals: `@map_a = global %main.bpfMapDef { i32 1, i32 2 }, section ".maps"` + "\n" +
				`@map_b = global %main.bpfMapDef { i32 1, i32 ptrtoint (ptr @x to i32), i32 3, i32 4, i32 5 }, section ".maps"` + "\n" +
				`@x = global i32 0`,
			wantErrs:  2,
			wantError: `map "map_a": initializer has 2 fields, want 5`,
		},
		{
			name:      "map whose type has too few fields",
			globals:   `@m = global %other.bpfMapDef zeroinitializer, section ".maps"`,
			wantErrs:  1,
			wantError: `map "m": its type %other.bpfMapDef has 2 fields, want 5 to 7`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(types + tt.globals + "\n")
			if err != nil {
				t.Fatal(err)
			}
			got, err := collectMapDefs(m)
			if tt.wantErrs > 0 {
				var merr *diag.Errors
				if !errors.As(err, &merr) || len(merr.Errs) != tt.wantErrs || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("collectMapDefs error = %v, want %d errors, one containing %q", err, tt.wantErrs, tt.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			values := make(map[string][]int, len(got))
			for _, md := range got {
				if md.g.Name != md.name || len(md.fields) != len(md.values) {
					t.Errorf("map %s: global %s, %d fields, %d values", md.name, md.g.Name, len(md.fields), len(md.values))
				}
				values[md.name] = md.values
			}
			if !reflect.DeepEqual(values, tt.want) {
				t.Errorf("collectMapDefs() = %v, want %v", values, tt.want)
			}
		})
	}
}

func TestReadMapDef(t *testing.T) {
	tests := []struct {
		name    string
		init    string
		n       int
		want    []int
		wantErr string
	}{
		{name: "zeroinitializer", init: "zeroinitializer", n: 5, want: []int{0, 0, 0, 0, 0}},
		{name: "initializer", init: "{ i32 27, i32 4, i32 8, i32 1024, i32 0 }", n: 5, want: []int{27, 4, 8, 1024, 0}},
		{name: "seven fields", init: "{ i32 12, i32 4, i32 4, i32 8, i32 0, i32 0, i32 0 }", n: 7, want: []int{12, 4, 4, 8, 0, 0, 0}},
		{name: "too few fields in the type", init: "zeroinitializer", n: 4, wantErr: "its type %T has 4 fields, want 5 to 7"},
		{name: "too many fields in the type", init: "zeroinitializer", n: 8, wantErr: "its type %T has 8 fields, want 5 to 7"},
		{name: "initializer of other fields", init: "{ i32 1, i32 2 }", n: 5, wantErr: "initializer has 2 fields, want 5"},
		{name: "field that is not a constant", init: "{ i32 1, i32 ptrtoint (ptr @x to i32), i32 3, i32 4, i32 5 }", n: 5,
			wantErr: "give each field a constant value"},
		{name: "initializer that is not a struct's", init: "undef", n: 5, wantErr: "give each field a constant value: undef"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &ir.Global{Name: "m", Type: "%T", Initializer: tt.init}
			got, err := readMapDef(g, tt.n)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("readMapDef error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.g != g || got.name != "m" || len(got.fields) != tt.n || !slices.Equal(got.values, tt.want) {
				t.Errorf("readMapDef = %+v, want m with %d fields, values %v", got, tt.n, tt.want)
			}
		})
	}
}

func TestInitializerFields(t *testing.T) {
	tests := []struct {
		init   string
		want   string
		wantOK bool
	}{
		{"zeroinitializer", "", true},
		{"{ i32 1, i32 4 }", "i32 1, i32 4", true},
		{"{}", "", true},
		{"42", "", false},
		{"{ i32 1", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.init, func(t *testing.T) {
			got, ok := initializerFields(tt.init)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("initializerFields(%q) = %q, %v, want %q, %v", tt.init, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestRewriteMapGlobal(t *testing.T) {
	tests := []struct {
		name     string
		n        int
		refs     []string
		wantType string
		wantInit string
	}{
		{
			name:     "values",
			n:        2,
			refs:     []string{"null", "@in1"},
			wantType: "{ ptr, ptr, [2 x ptr] }",
			wantInit: "{ ptr null, ptr null, [2 x ptr] [ptr null, ptr @in1] }",
		},
		{name: "no values", n: 3, wantType: "{ ptr, ptr, ptr }", wantInit: "zeroinitializer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &ir.Global{Name: "outer", Type: "%T", Initializer: "{ i32 1 }", Align: 4}
			rewriteMapGlobal(g, tt.n, tt.refs)
			if g.Type != tt.wantType || g.Initializer != tt.wantInit || g.Align != 8 || !g.Modified {
				t.Errorf("rewriteMapGlobal = %s %s, align %d, modified %v, want %s %s, align 8, modified",
					g.Type, g.Initializer, g.Align, g.Modified, tt.wantType, tt.wantInit)
			}
		})
	}
}

// typedMapIR is a bpf.Map[uint32, main.stats] global, with INIT as its initializer and DBG as its debug attachment.
const typedMapIR = `%"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]" = type { i32, i32, i32, i32, ptr, ptr }
@counts = global %"github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]" INIT, section ".maps", align 8DBG
!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "main.counts", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stats]", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !16)
!4 = !DIDerivedType(tag: DW_TAG_member, name: "Type", baseType: !8, size: 32)
!5 = !DIDerivedType(tag: DW_TAG_member, name: "MaxEntries", baseType: !8, size: 32, offset: 32)
!6 = !DIDerivedType(tag: DW_TAG_member, name: "MapFlags", baseType: !8, size: 32, offset: 64)
!7 = !DIDerivedType(tag: DW_TAG_member, name: "Pinning", baseType: !8, size: 32, offset: 96)
!8 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
!9 = !DIFile(filename: "x.go", directory: "/")
!10 = !DIDerivedType(tag: DW_TAG_member, name: "KEYNAME", baseType: !11, size: 64, offset: 128)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !8, size: 64)
!12 = !DIDerivedType(tag: DW_TAG_member, name: "value", baseType: !13, size: 64, offset: 192)
!13 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !14, size: 64)
!14 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.stats", baseType: !15)
!15 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.stats", size: 128, elements: !{})
!16 = !{!4, !5, !6, !7, !10, !12}
`

func TestCollectTypedMaps(t *testing.T) {
	tests := []struct {
		name       string
		init       string
		dbg        string
		keyName    string
		wantValues []int
		wantErr    string
	}{
		{
			name:       "fields and types",
			init:       "{ i32 1, i32 1024, i32 1, i32 1, ptr null, ptr null }",
			dbg:        ", !dbg !0",
			wantValues: []int{1, 1024, 1, 1},
		},
		{
			name:       "zero value",
			init:       "zeroinitializer",
			dbg:        ", !dbg !0",
			wantValues: []int{0, 0, 0, 0},
		},
		{
			name:    "field that is not a constant",
			init:    "{ i32 1, i32 ptrtoint (ptr @x to i32), i32 0, i32 0, ptr null, ptr null }",
			dbg:     ", !dbg !0",
			wantErr: "give each field a constant value",
		},
		{
			name:    "no debug information",
			init:    "zeroinitializer",
			wantErr: `map "counts": it has no debug information`,
		},
		{
			name:    "debug type without a key member",
			init:    "zeroinitializer",
			dbg:     ", !dbg !0",
			keyName: "notkey",
			wantErr: "its debug type has no key and value members",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyName := tt.keyName
			if keyName == "" {
				keyName = "key"
			}
			m, err := ir.Parse(strings.NewReplacer("INIT", tt.init, "DBG", tt.dbg, "KEYNAME", keyName).Replace(typedMapIR))
			if err != nil {
				t.Fatal(err)
			}
			maps, errs := collectTypedMaps(m, metadataByID(m))
			if tt.wantErr != "" {
				if len(errs) != 1 || !strings.Contains(errs[0].Error(), tt.wantErr) {
					t.Fatalf("collectTypedMaps errors = %v, want one containing %q", errs, tt.wantErr)
				}
				return
			}
			if len(errs) != 0 || len(maps) != 1 {
				t.Fatalf("collectTypedMaps = %v, %v, want one map", maps, errs)
			}
			got := maps[0]
			if got.name != "counts" || got.key != "!11" || got.value != "!13" || !slices.Equal(got.values, tt.wantValues) {
				t.Errorf("collectTypedMaps = %+v, want counts with values %v, key !11, and value !13", got, tt.wantValues)
			}
		})
	}
}

func TestReadTypedMap(t *testing.T) {
	tests := []struct {
		name       string
		init       string
		dbg        string
		keyName    string
		wantValues []int
		wantErr    string
	}{
		{name: "fields and types", init: "i32 1, i32 1024, i32 1, i32 1, ptr null, ptr null", dbg: ", !dbg !0",
			wantValues: []int{1, 1024, 1, 1}},
		{name: "zero value", dbg: ", !dbg !0", wantValues: []int{0, 0, 0, 0}},
		{name: "too few fields", init: "i32 1, i32 1024", dbg: ", !dbg !0", wantErr: "initializer has 2 fields, want 6"},
		{name: "field that is not a constant", init: "i32 1, ptr @x, i32 0, i32 0, ptr null, ptr null", dbg: ", !dbg !0",
			wantErr: "give each field a constant value"},
		{name: "no debug information", wantErr: "it has no debug information"},
		{name: "debug type without a key member", dbg: ", !dbg !0", keyName: "notkey",
			wantErr: "its debug type has no key and value members"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keyName := tt.keyName
			if keyName == "" {
				keyName = "key"
			}
			src := strings.NewReplacer("INIT", "zeroinitializer", "DBG", tt.dbg, "KEYNAME", keyName).Replace(typedMapIR)
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			got, err := readTypedMap(m.Globals[0], tt.init, metadataByID(m))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("readTypedMap error = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.key != "!11" || got.value != "!13" || !slices.Equal(got.values, tt.wantValues) {
				t.Errorf("readTypedMap = %+v, want values %v, key !11, and value !13", got, tt.wantValues)
			}
		})
	}
}

func TestRewriteMapForBTFModule(t *testing.T) {
	perMapIR := strings.Join([]string{
		`%main.bpfMapDef = type { i32, i32, i32, i32, i32 }`,
		`@main.counts = global %main.bpfMapDef { i32 1, i32 4, i32 8, i32 1024, i32 0 }, section ".maps", align 4, !dbg !0`,
		`@main.events = global %main.bpfMapDef { i32 27, i32 0, i32 0, i32 65536, i32 0 }, section ".maps", align 4, !dbg !3`,
		`!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())`,
		`!1 = distinct !DIGlobalVariable(name: "main.counts", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)`,
		`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfMapDef", baseType: !5)`,
		`!3 = !DIGlobalVariableExpression(var: !4, expr: !DIExpression())`,
		`!4 = distinct !DIGlobalVariable(name: "main.events", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)`,
		`!5 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfMapDef", size: 160, elements: !{})`,
		`!9 = !DIFile(filename: "x.go", directory: "/")`,
	}, "\n")
	tests := []struct {
		name    string
		src     string
		want    []string
		absent  []string
		wantErr string
		check   func(t *testing.T, out string)
	}{
		{
			name: "bpfMapDef declared in package main",
			src: strings.Join([]string{
				`%main.bpfMapDef = type { i32, i32, i32, i32, i32 }`,
				`@main.events = global %main.bpfMapDef { i32 27, i32 0, i32 0, i32 4096, i32 0 }, align 4, !dbg !0`,
				`!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())`,
				`!1 = distinct !DIGlobalVariable(name: "main.events", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)`,
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfMapDef", baseType: !5)`,
				`!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 160, elements: !{})`,
				`!9 = !DIFile(filename: "x.go", directory: "/")`,
			}, "\n"),
			want: []string{
				`@main.events = global { ptr, ptr, ptr, ptr, ptr } zeroinitializer`,
				`%main.bpfMapDef = type { i32, i32, i32, i32, i32 }`,
				"count: 27",
				"count: 4096",
			},
		},
		{
			name: "MapDef from the bpf package",
			src: strings.Join([]string{
				`%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }`,
				`@main.events = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 27, i32 0, i32 0, i32 4096, i32 0, i32 0 }, align 4, !dbg !0`,
				`!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())`,
				`!1 = distinct !DIGlobalVariable(name: "main.events", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)`,
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.MapDef", baseType: !5)`,
				`!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !{})`,
				`!9 = !DIFile(filename: "x.go", directory: "/")`,
			}, "\n"),
			want: []string{
				`@main.events = global { ptr, ptr, ptr, ptr, ptr, ptr } zeroinitializer`,
				`%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }`,
				"count: 27",
				"count: 4096",
			},
		},
		{
			// TinyGo gives a struct of six uint32 fields, such as XDP's xdp_md, the MapDef type.
			name: "struct sharing the MapDef type keeps its field offsets",
			src: strings.Join([]string{
				`%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }`,
				`@main.events = global %"github.com/kyleseneker/tinybpf/bpf.MapDef" { i32 27, i32 0, i32 0, i32 4096, i32 0, i32 0 }, align 4, !dbg !0`,
				`define i32 @xdp_prog(ptr %ctx) {`,
				`entry:`,
				`  %0 = getelementptr inbounds %"github.com/kyleseneker/tinybpf/bpf.MapDef", ptr %ctx, i32 0, i32 1`,
				`  %1 = load i32, ptr %0, align 4`,
				`  ret i32 %1`,
				`}`,
				`!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())`,
				`!1 = distinct !DIGlobalVariable(name: "main.events", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)`,
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "github.com/kyleseneker/tinybpf/bpf.MapDef", baseType: !5)`,
				`!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !{})`,
				`!9 = !DIFile(filename: "x.go", directory: "/")`,
			}, "\n"),
			want: []string{
				`@main.events = global { ptr, ptr, ptr, ptr, ptr, ptr } zeroinitializer`,
				`%"github.com/kyleseneker/tinybpf/bpf.MapDef" = type { i32, i32, i32, i32, i32, i32 }`,
				`  %0 = getelementptr inbounds %"github.com/kyleseneker/tinybpf/bpf.MapDef", ptr %ctx, i32 0, i32 1`,
			},
		},
		{
			name: "each map gets a struct of its own",
			src:  perMapIR,
			want: []string{
				"count: 1024", "count: 65536", "count: 27", "count: 8",
				`@main.counts = global { ptr, ptr, ptr, ptr, ptr } zeroinitializer`,
				// TinyGo gives every struct of five uint32 fields this type, so its fields must keep their offsets.
				`%main.bpfMapDef = type { i32, i32, i32, i32, i32 }`,
			},
			check: func(t *testing.T, out string) {
				t.Helper()
				structType := func(varName string) string {
					mat := regexp.MustCompile(`DIGlobalVariable\(name: "` + varName + `".*?type: (!\d+)`).FindStringSubmatch(out)
					if mat == nil {
						t.Fatalf("no DIGlobalVariable for %s in:\n%s", varName, out)
					}
					return mat[1]
				}
				counts, events := structType("main.counts"), structType("main.events")
				if counts == "!2" || events == "!2" || counts == events {
					t.Errorf("maps share a struct: counts=%s events=%s", counts, events)
				}
			},
		},
		{
			name: "map without debug information",
			src: strings.Join([]string{
				`%main.bpfMapDef = type { i32, i32, i32, i32, i32 }`,
				`@main.m = global %main.bpfMapDef { i32 1, i32 4, i32 4, i32 1, i32 0 }, section ".maps", align 4, !dbg !0`,
				`!0 = !DIFile(filename: "x.go", directory: "/")`,
			}, "\n"),
			wantErr: "is not a DIGlobalVariableExpression",
		},
		{
			name: "Map with key and value types",
			src: strings.NewReplacer("INIT", "{ i32 1, i32 1024, i32 0, i32 0, ptr null, ptr null }", "DBG", ", !dbg !0",
				"KEYNAME", "key").Replace(typedMapIR),
			want: []string{
				`@counts = global { ptr, ptr, ptr, ptr, ptr, ptr } zeroinitializer, section ".maps", align 8, !dbg !0`,
				`name: "type"`, `name: "max_entries"`, `name: "map_flags"`, `name: "pinning"`,
				`!DISubrange(count: 1024)`,
				`name: "key", baseType: !11, size: 64, offset: 256)`,
				`name: "value", baseType: !13, size: 64, offset: 320)`,
				`DICompositeType(tag: DW_TAG_structure_type, size: 384,`,
			},
			absent: []string{`type: !2, isLocal`},
		},
		{
			name: "prog array and maps of maps",
			src:  valuesMapsIR,
			want: []string{
				`@in1 = global { ptr, ptr, ptr, ptr, ptr, ptr } zeroinitializer, section ".maps"`,
				`@outer = global { ptr, ptr, ptr, ptr, ptr, [2 x ptr] } { ptr null, ptr null, ptr null, ptr null, ptr null, [2 x ptr] [ptr null, ptr @in1] }, section ".maps"`,
				`@progs = global { ptr, ptr, ptr, ptr, [1 x ptr] } { ptr null, ptr null, ptr null, ptr null, [1 x ptr] [ptr @parse] }, section ".maps"`,
				`@hashOuter = global { ptr, ptr, ptr, ptr, ptr } zeroinitializer, section ".maps"`,
				`!DISubroutineType(types: !{`,
				`!DISubrange(count: -1)`,
				`name: "values"`,
				// What the program's slice held is in the maps.
				`@"main$alloc.2" = internal global [2 x i64]`,
			},
			absent: []string{`@"main$alloc" =`, `@"main$alloc.1" =`},
		},
		{
			name:    "map of maps with neither Inner nor Values",
			src:     strings.Replace(valuesMapsIR, outerValues, noValues, 1),
			wantErr: `map "outer": give it an Inner, the definition of the maps it holds, or Values`,
		},
		{
			name:    "map of maps holding a value that is not a map",
			src:     strings.Replace(valuesMapsIR, `[ptr null, ptr @in1]`, `[ptr null, ptr @parse]`, 1),
			wantErr: `map "outer": its Values[1], @parse, is not a map`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src + "\n")
			if err != nil {
				t.Fatal(err)
			}
			err = rewriteMapForBTFModule(m)
			if tt.wantErr != "" {
				var de *diag.Errors
				if !errors.As(err, &de) || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("rewriteMapForBTFModule error = %v, want a diag error containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			requireText(t, out, tt.want, tt.absent)
			if tt.check != nil {
				tt.check(t, out)
			}
		})
	}
}

// requireText fails unless out contains each of want and none of absent.
func TestCompositeMembers(t *testing.T) {
	src := strings.NewReplacer("INIT", "zeroinitializer", "DBG", ", !dbg !0", "KEYNAME", "key").Replace(typedMapIR)
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	metaByID := metadataByID(m)
	members := map[string]string{"Type": "!8", "MaxEntries": "!8", "MapFlags": "!8", "Pinning": "!8", "key": "!11", "value": "!13"}
	tests := []struct {
		name string
		ref  string
		want map[string]string
	}{
		{"typedef of a struct", "!2", members},
		{"struct", "!3", members},
		{"struct without members", "!15", map[string]string{}},
		{"type that is not a struct", "!8", map[string]string{}},
		{"missing type", "!99", map[string]string{}},
		{"no type", "", map[string]string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := compositeMembers(tt.ref, metaByID); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("compositeMembers(%q) = %v, want %v", tt.ref, got, tt.want)
			}
		})
	}
}

func TestEmitMapDefStruct(t *testing.T) {
	tests := []struct {
		name       string
		fields     []mapFieldInfo
		values     []int
		types      []mapTypeMember
		valuesType string
		wantStruct int
		wantNext   int
		want       []string
	}{
		{
			name:       "fields",
			fields:     typedMapFields[:2],
			values:     []int{2, 1024},
			wantStruct: 19,
			wantNext:   20,
			want: []string{
				`!10 = !DISubrange(count: 2)`,
				`!11 = !DICompositeType(tag: DW_TAG_array_type, baseType: !9, elements: !{!10})`,
				`!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !11, size: 64)`,
				`!13 = !DIDerivedType(tag: DW_TAG_member, name: "type", baseType: !12, size: 64, offset: 0)`,
				`!14 = !DISubrange(count: 1024)`,
				`!17 = !DIDerivedType(tag: DW_TAG_member, name: "max_entries", baseType: !16, size: 64, offset: 64)`,
				`!18 = !{!13, !17}`,
				`!19 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, elements: !18)`,
			},
		},
		{
			name:       "fields and types",
			fields:     typedMapFields[:1],
			values:     []int{2},
			types:      []mapTypeMember{{cName: "key", ref: "!5"}, {cName: "value", ref: "!6"}},
			wantStruct: 17,
			wantNext:   18,
			want: []string{
				`!14 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !5, size: 64, offset: 64)`,
				`!15 = !DIDerivedType(tag: DW_TAG_member, name: "value", baseType: !6, size: 64, offset: 128)`,
				`!16 = !{!13, !14, !15}`,
				`!17 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !16)`,
			},
		},
		{
			// The values array has no size, so the struct's size is that of the members before it.
			name:       "values",
			fields:     typedMapFields[:1],
			values:     []int{12},
			types:      []mapTypeMember{{cName: "key", ref: "!5"}},
			valuesType: "!7",
			wantStruct: 17,
			wantNext:   18,
			want: []string{
				`!14 = !DIDerivedType(tag: DW_TAG_member, name: "key", baseType: !5, size: 64, offset: 64)`,
				`!15 = !DIDerivedType(tag: DW_TAG_member, name: "values", baseType: !7, offset: 128)`,
				`!16 = !{!13, !14, !15}`,
				`!17 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, elements: !16)`,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{}
			structID, next := emitMapDefStruct(m, 10, 9, tt.fields, tt.values, tt.types, tt.valuesType)
			if structID != tt.wantStruct || next != tt.wantNext {
				t.Errorf("emitMapDefStruct = %d, %d, want %d, %d", structID, next, tt.wantStruct, tt.wantNext)
			}
			requireText(t, ir.Serialize(m), tt.want, nil)
		})
	}
}

func requireText(t *testing.T, out string, want, absent []string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	for _, a := range absent {
		if strings.Contains(out, a) {
			t.Errorf("unexpected %q in:\n%s", a, out)
		}
	}
}
