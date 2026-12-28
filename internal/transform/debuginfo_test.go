package transform

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCompileUnit(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want string // the unit's reference; "" for none
	}{
		{"a unit", "!llvm.dbg.cu = !{!0}\n!0 = distinct !DICompileUnit(language: DW_LANG_Go, file: !1)\n!1 = !DIFile(filename: \"a.go\", directory: \"/\")", "!0"},
		{"no debug info", "@x = global i32 0", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			got := compileUnit(m)
			if tt.want == "" {
				if got != nil {
					t.Errorf("compileUnit() = %s, want nil", got.Ref())
				}
				return
			}
			if got == nil || got.Ref() != tt.want || got.Kind != "DICompileUnit" {
				t.Errorf("compileUnit() = %v, want %s", got, tt.want)
			}
		})
	}
}

func TestSubprogram(t *testing.T) {
	src := `define i32 @prog(ptr %ctx) !dbg !1 {
  ret i32 0
}
define i32 @nodebug(ptr %ctx) {
  ret i32 0
}
define i32 @located(ptr %ctx) !dbg !2 {
  ret i32 0
}
!1 = distinct !DISubprogram(name: "main.prog", spFlags: DISPFlagDefinition)
!2 = !DILocation(line: 1, column: 1, scope: !1)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		fn     int
		wantID int // 0 for none
	}{
		{0, 1},
		{1, 0},
		{2, 0}, // a !dbg that is not a DISubprogram
	}
	for _, tt := range tests {
		fn := m.Functions[tt.fn]
		t.Run(fn.Name, func(t *testing.T) {
			got, gotID := subprogram(m, fn), 0
			if got != nil {
				gotID = got.ID
			}
			if gotID != tt.wantID {
				t.Errorf("subprogram(%s) = !%d, want !%d", fn.Name, gotID, tt.wantID)
			}
		})
	}
}

func TestGlobalVar(t *testing.T) {
	src := `@a = global i32 0, !dbg !1
@b = global i32 0
@c = global i32 0, !dbg !3
@d = global i32 0, !dbg !4
!1 = !DIGlobalVariableExpression(var: !2, expr: !DIExpression())
!2 = distinct !DIGlobalVariable(name: "main.a", type: !5)
!3 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!4 = !DIGlobalVariableExpression(var: !3, expr: !DIExpression())
!5 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		global  string
		wantID  int // 0 for none
		wantErr string
	}{
		{"a", 2, ""},
		{"b", 0, ""},
		{"c", 0, "!dbg !3 is not a DIGlobalVariableExpression"},
		{"d", 0, `!4 var "!3" is not a DIGlobalVariable`},
		{"missing", 0, ""},
	}
	globals := m.GlobalsByName()
	for _, tt := range tests {
		t.Run(tt.global, func(t *testing.T) {
			got, err := globalVar(m, globals[tt.global])
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("globalVar(%s) error = %v, want it to contain %q", tt.global, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			gotID := 0
			if got != nil {
				gotID = got.ID
			}
			if gotID != tt.wantID {
				t.Errorf("globalVar(%s) = !%d, want !%d", tt.global, gotID, tt.wantID)
			}
		})
	}
}

func TestTypeName(t *testing.T) {
	m := mustParse(t, `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.flow", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 192, elements: !{})
`)
	tests := []struct {
		name, ref, irType string
		want              string
	}{
		{"named type that LLVM's linker names otherwise", "!1", `%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, "main.flow"},
		{"type without a name", "!2", "{ i32, i32 }", ""},
		{"no debug type", "", `%"github.com/kyleseneker/tinybpf/bpf.MapDef"`, "github.com/kyleseneker/tinybpf/bpf.MapDef"},
		{"no debug type or name", "", "i32", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := typeName(m, tt.ref, tt.irType); got != tt.want {
				t.Errorf("typeName(%q, %q) = %q, want %q", tt.ref, tt.irType, got, tt.want)
			}
		})
	}
}

func TestGlobalTypeName(t *testing.T) {
	m := mustParse(t, `@described = global %main.a zeroinitializer, !dbg !1
@plain = global %main.a zeroinitializer
!1 = !DIGlobalVariableExpression(var: !2, expr: !DIExpression())
!2 = distinct !DIGlobalVariable(name: "main.described", type: !3)
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.b", baseType: null)
`)
	tests := []struct{ global, want string }{
		{"described", "main.b"},
		{"plain", "main.a"},
	}
	globals := m.GlobalsByName()
	for _, tt := range tests {
		t.Run(tt.global, func(t *testing.T) {
			if got := globalTypeName(m, globals[tt.global]); got != tt.want {
				t.Errorf("globalTypeName(%s) = %q, want %q", tt.global, got, tt.want)
			}
		})
	}
}

func TestElements(t *testing.T) {
	src := `!1 = !DICompositeType(tag: DW_TAG_structure_type, elements: !2)
!2 = !{!3, !4}
!3 = !DIDerivedType(tag: DW_TAG_member, name: "a")
!4 = !DIDerivedType(tag: DW_TAG_member, name: "b")
!5 = !DICompositeType(tag: DW_TAG_array_type, elements: !{!6})
!6 = !DISubrange(count: 4)
!7 = !DICompositeType(tag: DW_TAG_structure_type, elements: !{})
!8 = !DICompositeType(tag: DW_TAG_structure_type)
!9 = !DICompositeType(tag: DW_TAG_structure_type, elements: !3)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		comp string
		want []int
	}{
		{"members by reference", "!1", []int{3, 4}},
		{"subranges inline", "!5", []int{6}},
		{"empty", "!7", nil},
		{"no elements", "!8", nil},
		{"elements that are not a tuple", "!9", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []int
			for _, mn := range elements(m, m.Meta(tt.comp)) {
				got = append(got, mn.ID)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("elements(%s) = %v, want %v", tt.comp, got, tt.want)
			}
		})
	}
}

func TestResolveTypedefs(t *testing.T) {
	src := `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.a", baseType: !2)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.b", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type)
!4 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !1)
!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.c", baseType: !9)
`
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		node   string
		wantID int // 0 for none
	}{
		{"a chain of typedefs", "!1", 3},
		{"not a typedef", "!4", 4},
		{"a typedef of a missing type", "!5", 0},
		{"no node", "!9", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotID := 0
			if got := resolveTypedefs(m, m.Meta(tt.node)); got != nil {
				gotID = got.ID
			}
			if gotID != tt.wantID {
				t.Errorf("resolveTypedefs(%s) = !%d, want !%d", tt.node, gotID, tt.wantID)
			}
		})
	}
}

func TestArrayStruct(t *testing.T) {
	m, err := ir.Parse(`!1 = !DICompositeType(tag: DW_TAG_array_type, baseType: !3)
!2 = !DICompositeType(tag: DW_TAG_array_type, baseType: !1)
!3 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.a", baseType: !4)
!4 = !DICompositeType(tag: DW_TAG_structure_type)
!5 = !DICompositeType(tag: DW_TAG_array_type, baseType: !9)
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		array string
		want  *ir.MetadataNode
	}{
		{"an array of structs", "!1", m.Meta("!4")},
		{"an array of arrays", "!2", m.Meta("!4")},
		{"an array of a missing type", "!5", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := arrayStruct(m, m.Meta(tt.array)); got != tt.want {
				t.Errorf("arrayStruct(%s) = %v, want %v", tt.array, got, tt.want)
			}
		})
	}
}

func TestLocation(t *testing.T) {
	m := mustParse(t, "!1 = distinct !DISubprogram(name: \"main.f\")\n!2 = !DILocation(line: 3, column: 4, scope: !1)\n")
	tests := []struct {
		inst   string
		wantID int // 0 for none
	}{
		{"  ret i32 0, !dbg !2", 2},
		{"  ret i32 0, !dbg !1", 0},
		{"  ret i32 0, !dbg !9", 0},
		{"  ret i32 0", 0},
		{"    #dbg_value(i32 0, !1, !DIExpression(), !2)", 2},
	}
	for _, tt := range tests {
		t.Run(tt.inst, func(t *testing.T) {
			gotID := 0
			if got := location(m, ir.ParseInstruction(tt.inst)); got != nil {
				gotID = got.ID
			}
			if gotID != tt.wantID {
				t.Errorf("location(%q) = !%d, want !%d", tt.inst, gotID, tt.wantID)
			}
		})
	}
}

func TestDbgAttachment(t *testing.T) {
	tests := []struct {
		inst, want string
	}{
		{"  ret i32 0, !dbg !2", ", !dbg !2"},
		{"  %0 = call ptr @llvm.preserve.struct.access.index.p0.p0(ptr %p, i32 0, i32 0), !dbg !5, !llvm.preserve.access.index !7", ", !dbg !5"},
		{"  ret i32 0", ""},
	}
	for _, tt := range tests {
		t.Run(tt.inst, func(t *testing.T) {
			if got := dbgAttachment(ir.ParseInstruction(tt.inst)); got != tt.want {
				t.Errorf("dbgAttachment(%q) = %q, want %q", tt.inst, got, tt.want)
			}
		})
	}
}

func TestScopes(t *testing.T) {
	m := mustParse(t, `!1 = distinct !DISubprogram(name: "main.f", scope: !9)
!2 = distinct !DILexicalBlock(scope: !1, line: 2)
!3 = !DILexicalBlockFile(scope: !2, discriminator: 1)
!4 = !DILocation(line: 3, scope: !3)
!5 = !DILocation(line: 3, scope: !1)
!6 = !DILocation(line: 3, scope: !8)
!7 = !DILexicalBlock(scope: !10, line: 1)
!10 = !DILexicalBlock(scope: !7, line: 1)
!11 = !DILocation(line: 3, scope: !7)
!9 = !DIFile(filename: "f.go", directory: "")
`)
	tests := []struct {
		name string
		loc  string
		want []int
	}{
		{"lexical blocks, then their subprogram", "!4", []int{3, 2, 1}},
		{"a subprogram", "!5", []int{1}},
		{"a missing scope", "!6", nil},
		{"a cycle", "!11", []int{7, 10}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []int
			for _, s := range scopes(m, m.Meta(tt.loc)) {
				got = append(got, s.ID)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("scopes(%s) = %v, want %v", tt.loc, got, tt.want)
			}
		})
	}
}

func TestFileOf(t *testing.T) {
	m := mustParse(t, `!1 = !DIFile(filename: "f.go", directory: "")
!2 = distinct !DISubprogram(name: "main.f", file: !1)
!3 = distinct !DISubprogram(name: "main.g")
!4 = distinct !DISubprogram(name: "main.h", file: !2)
!5 = distinct !DIGlobalVariable(name: "main.x", file: !1, line: 3)
`)
	tests := []struct {
		name   string
		node   string
		wantID int // 0 for none
	}{
		{"a subprogram", "!2", 1},
		{"a variable", "!5", 1},
		{"no file", "!3", 0},
		{"a file that is not a DIFile", "!4", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotID := 0
			if got := fileOf(m, m.Meta(tt.node)); got != nil {
				gotID = got.ID
			}
			if gotID != tt.wantID {
				t.Errorf("fileOf(%s) = !%d, want !%d", tt.node, gotID, tt.wantID)
			}
		})
	}
}

func TestFileLine(t *testing.T) {
	tests := []struct {
		name string
		file *ir.MetadataNode
		want string
	}{
		{"a file", &ir.MetadataNode{Kind: "DIFile", Fields: map[string]string{"filename": "prog.go"}}, "prog.go:12"},
		{"a file whose name LLVM escapes", &ir.MetadataNode{Kind: "DIFile", Fields: map[string]string{"filename": `pr\C3\B3g ram.go`}},
			"pr\u00f3g ram.go:12"},
		{"a file without a name", &ir.MetadataNode{Kind: "DIFile", Fields: map[string]string{}}, ""},
		{"no file", nil, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := fileLine(tt.file, "12"); got != tt.want {
				t.Errorf("fileLine() = %q, want %q", got, tt.want)
			}
		})
	}
}

// mustParse parses src, failing the test if it cannot.
func mustParse(t *testing.T, src string) *ir.Module {
	t.Helper()
	m, err := ir.Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// mustParseType parses s, an LLVM type, failing the test if it cannot.
func mustParseType(t *testing.T, s string) *ir.Type {
	t.Helper()
	typ, err := ir.ParseType(s)
	if err != nil {
		t.Fatal(err)
	}
	return typ
}

func TestSourceLoc(t *testing.T) {
	m, err := ir.Parse(strings.NewReplacer("PROG_PANIC", "  ret i32 0", "HELPER_PANIC", "  ret i32 0").Replace(panicsIR) + inlinedMeta)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, inst, want string
	}{
		{"subprogram scope", "  call void @f(), !dbg !11", "probe.go:7"},
		{"lexical block scope", "  call void @f(), !dbg !22", "probe.go:14"},
		{"no location", "  call void @f()", ""},
		{"not a location", "  call void @f(), !dbg !10", ""},
		{"missing node", "  call void @f(), !dbg !99", ""},
		{"inlined from the bpf package", "  call void @f(), !dbg !33", "probe.go:7"},
		{"inlined from the bpf package, through the bpf package", "  call void @f(), !dbg !36", "probe.go:7"},
		{"inlined from the bpf package at a missing node", "  call void @f(), !dbg !35", ""},
		{"inlined from the runtime", "  call void @f(), !dbg !45", "probe.go:7"},
		{"inlined from package main", "  call void @f(), !dbg !43", "probe.go:5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := sourceLoc(m, ir.ParseInstruction(tt.inst)); got != tt.want {
				t.Errorf("sourceLoc(%q) = %q, want %q", tt.inst, got, tt.want)
			}
		})
	}
}

func TestLocSubprogram(t *testing.T) {
	m, err := ir.Parse(strings.NewReplacer("PROG_PANIC", "  ret i32 0", "HELPER_PANIC", "  ret i32 0").Replace(panicsIR) + inlinedMeta)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		loc  int
		want int // the subprogram's ID, or 0 for none
	}{
		{"subprogram scope", 11, 10},
		{"lexical block scope", 22, 20},
		{"lexical block of an inlined function", 33, 31},
		{"missing scope", 99, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loc := m.Meta(fmt.Sprintf("!%d", tt.loc))
			if loc == nil {
				loc = &ir.MetadataNode{Kind: "DILocation", Fields: map[string]string{"scope": "!98"}}
			}
			gotID := 0
			if got := locSubprogram(m, loc); got != nil {
				gotID = got.ID
			}
			if gotID != tt.want {
				t.Errorf("locSubprogram(!%d) = !%d, want !%d", tt.loc, gotID, tt.want)
			}
		})
	}
}

func TestIsLibraryFunc(t *testing.T) {
	tests := []struct {
		name string
		sp   *ir.MetadataNode
		want bool
	}{
		{"Go name", &ir.MetadataNode{Fields: map[string]string{"name": "(*github.com/kyleseneker/tinybpf/bpf.Map[K, V]).Lookup"}}, true},
		{"BTF identifier", &ir.MetadataNode{Fields: map[string]string{"name": "__github_com_kyleseneker_tinybpf_bpf_Map_uint32__uint64___Lookup"}}, true},
		{"linkage name", &ir.MetadataNode{Fields: map[string]string{"name": "Lookup", "linkageName": "github.com/kyleseneker/tinybpf/bpf.MapLookupElem"}}, true},
		{"package main", &ir.MetadataNode{Fields: map[string]string{"name": "main.bump"}}, false},
		{"package with the bpf package's path as a prefix", &ir.MetadataNode{Fields: map[string]string{"name": "github.com/kyleseneker/tinybpf/bpfx.F"}}, false},
		{"runtime", &ir.MetadataNode{Fields: map[string]string{"name": "runtime.stringEqual", "linkageName": "runtime.stringEqual"}}, true},
		{"runtime's BTF identifier", &ir.MetadataNode{Fields: map[string]string{"name": "runtime_stringEqual", "linkageName": "runtime_stringEqual"}}, true},
		{"none", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isLibraryFunc(tt.sp); got != tt.want {
				t.Errorf("isLibraryFunc() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGlobalLoc(t *testing.T) {
	tests := []struct {
		name string
		ir   string
		want string
	}{
		{"with debug information", "@x = global i32 0, align 4, !dbg !7", "prog.go:12"},
		{"without debug information", "@x = global i32 0, align 4", ""},
		{"debug attachment that is not a variable's", "@x = global i32 0, align 4, !dbg !5", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.ir + "\n" + closedWorldMeta)
			if err != nil {
				t.Fatal(err)
			}
			if got := globalLoc(m, m.Globals[0]); got != tt.want {
				t.Errorf("globalLoc() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestGoLine(t *testing.T) {
	tests := []struct {
		loc, want string
	}{
		{"probe.go:7", " (probe.go:7)"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.loc, func(t *testing.T) {
			if got := goLine(tt.loc); got != tt.want {
				t.Errorf("goLine(%q) = %q, want %q", tt.loc, got, tt.want)
			}
		})
	}
}

func TestFuncLoc(t *testing.T) {
	m := mustParse(t, `define i32 @prog(ptr %ctx) !dbg !1 {
  ret i32 0
}
define i32 @nodebug(ptr %ctx) {
  ret i32 0
}
define i32 @noline(ptr %ctx) !dbg !3 {
  ret i32 0
}
!1 = distinct !DISubprogram(name: "main.prog", file: !2, line: 12, spFlags: DISPFlagDefinition)
!2 = !DIFile(filename: "prog.go", directory: "/src")
!3 = distinct !DISubprogram(name: "main.noline", file: !2, spFlags: DISPFlagDefinition)
`)
	for i, want := range []string{"prog.go:12", "", ""} {
		fn := m.Functions[i]
		t.Run(fn.Name, func(t *testing.T) {
			if got := funcLoc(m, fn); got != want {
				t.Errorf("funcLoc(%s) = %q, want %q", fn.Name, got, want)
			}
		})
	}
}

func TestPrototype(t *testing.T) {
	m, err := ir.Parse(`!1 = distinct !DISubprogram(name: "main.hook", type: !3)
!2 = distinct !DISubprogram(name: "main.none", type: !4)
!3 = !DISubroutineType(types: !{null, !5, !5})
!4 = !DISubroutineType(types: !{!5})
!5 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		sp   string
		want []string
	}{
		{"no result, and two parameters", "!1", []string{"null", "!5", "!5"}},
		{"result, and no parameter", "!2", []string{"!5"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := prototype(m, m.Meta(tt.sp)); !slices.Equal(got, tt.want) {
				t.Errorf("prototype(%s) = %q, want %q", tt.sp, got, tt.want)
			}
		})
	}
}

func TestCheckScalarParams(t *testing.T) {
	tests := []struct {
		name    string
		types   string
		wantErr string
	}{
		{"none", "!10", ""},
		{"integers and pointers", "!10, !10, !11, !12, !17, !30", ""},
		{"struct", "!10, !10, !13", "its parameter b is a stat, not an integer or a pointer"},
		{"array", "!10, !22", "its parameter a is an array, not an integer or a pointer"},
		{"function", "!10, !23", "its parameter a is a function, not an integer or a pointer"},
		{"float", "!10, !31", "its parameter a is a float64, not an integer or a pointer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`!1 = distinct !DISubprogram(name: "main.f", type: !2, retainedNodes: !{!3, !4})
!2 = !DISubroutineType(types: !{` + tt.types + `})
!3 = !DILocalVariable(name: "a", arg: 1, scope: !1)
!4 = !DILocalVariable(name: "b", arg: 2, scope: !1)
!30 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!31 = !DIBasicType(name: "float64", size: 64, encoding: DW_ATE_float)
` + globalFuncTypes)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			if err := checkScalarParams(m, m.Meta("!1")); err != nil {
				got = err.Error()
			}
			if got != tt.wantErr {
				t.Errorf("checkScalarParams error = %q, want %q", got, tt.wantErr)
			}
		})
	}
}

func TestParamVariables(t *testing.T) {
	m, err := ir.Parse(`!1 = distinct !DISubprogram(name: "main.hook", retainedNodes: !{!5, !4, !3, !2})
!2 = !DILocalVariable(name: "ctx", arg: 1, scope: !1)
!3 = !DILocalVariable(name: "n", arg: 2, scope: !1)
!4 = !DILocalVariable(name: "sum", scope: !1)
!5 = !DILabel(scope: !1, name: "retry", line: 9)
!6 = distinct !DISubprogram(name: "main.none")
`)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		sp   string
		want map[int]string
	}{
		{"parameters beside a local variable and a label", "!1", map[int]string{1: "ctx", 2: "n"}},
		{"no parameter", "!6", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := paramVariables(m, m.Meta(tt.sp))
			if len(got) != len(tt.want) {
				t.Errorf("paramVariables() has %d variables, want %d", len(got), len(tt.want))
			}
			for arg, want := range tt.want {
				if v := got[arg]; v == nil || v.Fields["name"] != want {
					t.Errorf("paramVariables()[%d] = %v, want %s", arg, v, want)
				}
			}
		})
	}
}

func TestDescribeType(t *testing.T) {
	m, err := ir.Parse(globalFuncTypes)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		ref  string
		want string
	}{
		{"struct", "!13", "a stat"},
		{"array", "!22", "an array"},
		{"function", "!23", "a function"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := describeType(m, tt.ref); got != tt.want {
				t.Errorf("describeType(%s) = %q, want %q", tt.ref, got, tt.want)
			}
		})
	}
}
