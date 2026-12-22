package ir

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/testutil"
)

const mapAndHelperIR = `target triple = "x86_64-unknown-linux-gnu"

@main.events = global %main.bpfMapDef { i32 27, i32 0, i32 0, i32 16777216, i32 0 }, align 4

define i32 @my_func(ptr %ctx) #0 {
entry:
  %0 = call i64 @main.bpfGetCurrentPidTgid(ptr undef) #7
  ret i32 0
}

attributes #0 = { "target-cpu"="generic" "target-features"="+neon" }
`

const runtimeAndAllocIR = `define void @runtime.runMain() {
entry:
  ret void
}

define i32 @handle(ptr %ctx) {
entry:
  %buf = call align 4 dereferenceable(16) ptr @runtime.alloc(i64 16, ptr null, ptr undef)
  %1 = call i64 @main.bpfRingbufOutput(ptr @main.events, ptr %buf, i64 16, i64 0, ptr undef) #7
  ret i32 0
}
`

const coreFieldExistsIR = `%main.bpfCoreTaskStruct = type { i32, i32 }

declare i32 @main.bpfCoreFieldExists(ptr, ptr)

define void @main.prog(ptr %ctx) {
entry:
  %core = alloca %main.bpfCoreTaskStruct, align 4
  %1 = getelementptr inbounds i8, ptr %core, i64 4
  %2 = call i32 @main.bpfCoreFieldExists(ptr nonnull %1, ptr undef)
  ret void
}
`

const coreGEPIR = `%main.bpfCoreTaskStruct = type { i32, i32, [16 x i8] }

define i32 @tracepoint_handler(ptr %ctx) {
entry:
  %task = call ptr inttoptr (i64 35 to ptr)()
  %pid_ptr = getelementptr inbounds %main.bpfCoreTaskStruct, ptr %task, i32 0, i32 0
  %pid = load i32, ptr %pid_ptr
  ret i32 %pid
}
`

const metadataIR = `!0 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreTaskStruct", size: 192, elements: !{!1, !2, !3})
!1 = !DIDerivedType(tag: DW_TAG_member, name: "Pid", baseType: !4, size: 32, offset: 0)
!2 = !DIDerivedType(tag: DW_TAG_member, name: "Tgid", baseType: !4, size: 32, offset: 32)
!3 = !DIDerivedType(tag: DW_TAG_member, name: "Comm", baseType: !5, size: 128, offset: 64)
!4 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!5 = !DICompositeType(tag: DW_TAG_array_type, baseType: !6, elements: !{!7})
!6 = !DIBasicType(name: "byte", size: 8, encoding: DW_ATE_unsigned)
!7 = !DISubrange(count: 16)
`

const datasectionsIR = `@main.myConfig = global i64 42, align 8
@main.myTable = constant [4 x i32] [i32 1, i32 2, i32 3, i32 4], align 4
@main.counter = global i64 zeroinitializer, align 8
@main.events = global %main.bpfMapDef { i32 27, i32 0, i32 0, i32 16777216, i32 0 }, align 4
@_license = global [4 x i8] c"GPL\00", section "license", align 1
`

const cleanupIR = `; Function Attrs: nounwind
declare void @unused_func()

declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)

define i32 @my_func() #4 {
entry:
  call void @llvm.memset.p0.i64(ptr null, i8 0, i64 16, i1 false)
  ret i32 0
}

attributes #0 = { nounwind }
attributes #4 = { nounwind }
`

// multiLineIR has what LLVM writes on several lines: LLVM 23's module asm, and a switch's cases.
const multiLineIR = `target triple = "bpf"

module asm
    ".section .comment,\22MS\22,@progbits,1"
    ".asciz \22tinybpf arch=amd64\22"

define i32 @f(i16 %x) {
entry:
  switch i16 %x, label %d [
    i16 2048, label %a
    i16 2, label %d
  ]

a:                                                ; preds = %entry
  ret i32 1

d:                                                ; preds = %entry, %entry
  ret i32 0
}
`

func testRoundTrip(t *testing.T, name, input string) {
	t.Helper()
	m, err := Parse(input)
	if err != nil {
		t.Fatalf("%s: Parse: %v", name, err)
	}
	output := Serialize(m)

	inLines := strings.Split(input, "\n")
	outLines := strings.Split(output, "\n")

	if len(inLines) != len(outLines) {
		t.Errorf("%s: line count mismatch: input %d, output %d", name, len(inLines), len(outLines))
		maxShow := 20
		if len(inLines) > maxShow || len(outLines) > maxShow {
			t.Logf("first %d lines of diff:", maxShow)
		}
		for i := 0; i < len(inLines) && i < len(outLines) && i < maxShow; i++ {
			if inLines[i] != outLines[i] {
				t.Logf("  line %d:\n    in:  %q\n    out: %q", i+1, inLines[i], outLines[i])
			}
		}
		return
	}

	for i := range inLines {
		if inLines[i] != outLines[i] {
			t.Errorf("%s: line %d differs:\n  in:  %q\n  out: %q", name, i+1, inLines[i], outLines[i])
		}
	}
}

func hasEntryWithKind(m *Module, kind TopLevelKind, text string) bool {
	for _, e := range m.Entries {
		if e.Kind == kind && strings.Contains(e.Raw, text) {
			return true
		}
	}
	return false
}

func countEntriesOfKind(m *Module, kind TopLevelKind) int {
	n := 0
	for _, e := range m.Entries {
		if e.Kind == kind {
			n++
		}
	}
	return n
}

func TestParseHeaders(t *testing.T) {
	tests := []struct {
		name  string
		input string
		check func(*testing.T, *Module)
	}{
		{
			name:  "empty input",
			input: "",
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.Functions) != 0 {
					t.Errorf("Functions = %d, want 0", len(m.Functions))
				}
			},
		},
		{
			name:  "minimal.ll",
			input: testutil.ReadFixture(t, "minimal.ll"),
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if m.Triple != "bpf" {
					t.Errorf("Triple = %q, want %q", m.Triple, "bpf")
				}
				if len(m.Functions) != 1 {
					t.Fatalf("Functions = %d, want 1", len(m.Functions))
				}
				fn := m.Functions[0]
				if fn.Name != "xdp_prog" {
					t.Errorf("Name = %q", fn.Name)
				}
				if fn.Section != "xdp" {
					t.Errorf("Section = %q", fn.Section)
				}
				if fn.RetType != "i64" {
					t.Errorf("RetType = %q", fn.RetType)
				}
			},
		},
		{
			name:  "SampleIR",
			input: testutil.SampleIR("my_program"),
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if m.DataLayout != "e-m:o-p270:32:32" {
					t.Errorf("DataLayout = %q", m.DataLayout)
				}
				if m.Triple != "arm64-apple-macosx11.0.0" {
					t.Errorf("Triple = %q", m.Triple)
				}
				if len(m.Functions) != 1 {
					t.Fatalf("Functions = %d, want 1", len(m.Functions))
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if tt.check != nil {
				tt.check(t, m)
			}
		})
	}
}

func TestParseGlobalsAndDeclares(t *testing.T) {
	tests := []struct {
		name  string
		input string
		check func(*testing.T, *Module)
	}{
		{
			name:  "mapAndHelperIR",
			input: mapAndHelperIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.Globals) != 1 {
					t.Fatalf("Globals = %d, want 1", len(m.Globals))
				}
				if m.Globals[0].Name != "main.events" {
					t.Errorf("Global name = %q", m.Globals[0].Name)
				}
				if m.Globals[0].Align != 4 {
					t.Errorf("Align = %d", m.Globals[0].Align)
				}
				if len(m.AttrGroups) != 1 {
					t.Fatalf("AttrGroups = %d, want 1", len(m.AttrGroups))
				}
				if m.AttrGroups[0].ID != "0" {
					t.Errorf("AttrGroup ID = %q", m.AttrGroups[0].ID)
				}
			},
		},
		{
			name:  "datasectionsIR",
			input: datasectionsIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.Globals) != 5 {
					t.Fatalf("Globals = %d, want 5", len(m.Globals))
				}
				license := m.Globals[4]
				if license.Section != "license" {
					t.Errorf("license section = %q", license.Section)
				}
			},
		},
		{
			name:  "cleanupIR",
			input: cleanupIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if decls := declaresOf(m); len(decls) != 2 {
					t.Fatalf("declares = %d, want 2", len(decls))
				}
				if len(m.AttrGroups) != 2 {
					t.Fatalf("AttrGroups = %d, want 2", len(m.AttrGroups))
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tt.check(t, m)
		})
	}
}

func TestParseFunctions(t *testing.T) {
	tests := []struct {
		name  string
		input string
		check func(*testing.T, *Module)
	}{
		{
			name:  "runtimeAndAllocIR",
			input: runtimeAndAllocIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.Functions) != 2 {
					t.Fatalf("Functions = %d, want 2", len(m.Functions))
				}
				if m.Functions[0].Name != "runtime.runMain" {
					t.Errorf("func[0] = %q", m.Functions[0].Name)
				}
				if m.Functions[1].Name != "handle" {
					t.Errorf("func[1] = %q", m.Functions[1].Name)
				}
			},
		},
		{
			name: "quoted method name",
			input: "define internal void @\"main.(*event).fill\"(ptr %e, ptr %context) {\nentry:\n  ret void\n}\n" +
				"define i32 @prog(ptr %ctx) {\nentry:\n  call void @\"main.(*event).fill\"(ptr %ctx, ptr undef)\n  ret i32 0\n}\n",
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.Functions) != 2 {
					t.Fatalf("Functions = %d, want 2", len(m.Functions))
				}
				if m.Functions[0].Name != "main.(*event).fill" {
					t.Errorf("func[0] = %q, want main.(*event).fill", m.Functions[0].Name)
				}
				if m.Functions[0].Params != "ptr %e, ptr %context" {
					t.Errorf("params = %q", m.Functions[0].Params)
				}
			},
		},
		{
			name:  "coreGEPIR",
			input: coreGEPIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.TypeDefs) != 1 {
					t.Fatalf("TypeDefs = %d, want 1", len(m.TypeDefs))
				}
				if m.TypeDefs[0].Name != "%main.bpfCoreTaskStruct" {
					t.Errorf("TypeDef name = %q", m.TypeDefs[0].Name)
				}
				if len(m.Functions) != 1 {
					t.Fatalf("Functions = %d, want 1", len(m.Functions))
				}
				if len(m.Functions[0].Blocks) == 0 {
					t.Fatal("no blocks")
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tt.check(t, m)
		})
	}
}

func TestParseDefine(t *testing.T) {
	tests := []struct {
		name    string
		line    string
		want    Function
		wantErr bool
	}{
		{name: "simple", line: "define i32 @my_func() {", want: Function{Name: "my_func", RetType: "i32"}},
		{name: "linkage", line: "define internal i32 @f() {", want: Function{Name: "f", Linkage: "internal", RetType: "i32"}},
		{name: "preemption and visibility", line: "define dso_local hidden i64 @f() {",
			want: Function{Name: "f", RetAttrs: "dso_local hidden", RetType: "i64"}},
		{name: "linkage, keywords, and a return attribute", line: "define private dso_local fastcc noundef i32 @f() {",
			want: Function{Name: "f", Linkage: "private", RetAttrs: "dso_local fastcc noundef", RetType: "i32"}},
		{name: "available_externally", line: "define available_externally i64 @f() {",
			want: Function{Name: "f", Linkage: "available_externally", RetType: "i64"}},
		{name: "named struct", line: "define internal %main.event @main.newEvent(ptr %m) {",
			want: Function{Name: "main.newEvent", Linkage: "internal", RetType: "%main.event", Params: "ptr %m"}},
		{name: "literal struct", line: "define internal noundef { i32, i1 } @f(ptr %c) {",
			want: Function{Name: "f", Linkage: "internal", RetAttrs: "noundef", RetType: "{ i32, i1 }", Params: "ptr %c"}},
		{name: "nested struct", line: "define internal { ptr, { i64, i64 } } @f() {",
			want: Function{Name: "f", Linkage: "internal", RetType: "{ ptr, { i64, i64 } }"}},
		{name: "packed struct", line: "define <{ i8, i32 }> @f() {", want: Function{Name: "f", RetType: "<{ i8, i32 }>"}},
		{name: "array", line: "define [2 x i64] @f() {", want: Function{Name: "f", RetType: "[2 x i64]"}},
		{name: "align, a return attribute", line: "define internal align 8 ptr @f() {",
			want: Function{Name: "f", Linkage: "internal", RetAttrs: "align 8", RetType: "ptr"}},
		{name: "attributes with arguments", line: "define dereferenceable(16) range(i32 0, 5) i32 @f() {",
			want: Function{Name: "f", RetAttrs: "dereferenceable(16) range(i32 0, 5)", RetType: "i32"}},
		{name: "parameters with attributes",
			line: "define noundef i32 @f(ptr align 8 captures(none) %ctx) local_unnamed_addr #2 {",
			want: Function{Name: "f", RetAttrs: "noundef", RetType: "i32", Params: "ptr align 8 captures(none) %ctx",
				Attrs: "local_unnamed_addr #2"}},
		{name: "a quoted name", line: `define void @"main.(*T).m"(ptr %a) #1 !dbg !3 {`,
			want: Function{Name: "main.(*T).m", RetType: "void", Params: "ptr %a", Attrs: "#1",
				Metadata: Attachments{{Key: "dbg", Value: "!3"}}}},
		{name: "as TinyGo writes a program",
			line: `define internal i32 @main.f(ptr %ctx) unnamed_addr #0 section "kprobe/x" !dbg !5 {`,
			want: Function{Name: "main.f", Linkage: "internal", RetType: "i32", Params: "ptr %ctx", Attrs: "unnamed_addr #0",
				Section: "kprobe/x", Metadata: Attachments{{Key: "dbg", Value: "!5"}}}},
		{name: "no return type", line: "define internal @f() {", wantErr: true},
		{name: "no name", line: "define i32 missing() {", wantErr: true},
		{name: "no parameter list", line: "define i32 @f {", wantErr: true},
		{name: "no body", line: "define i32 @f()", wantErr: true},
		{name: "text between the type and the name", line: "define i32 x @f() {", wantErr: true},
		{name: "a clause tinybpf does not read", line: `define i32 @f() section "x" align 16 {`, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn, err := parseDefine(tt.line)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("parseDefine(%q) = %+v, want an error", tt.line, fn)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(*fn, tt.want) {
				t.Errorf("parseDefine(%q) = %+v, want %+v", tt.line, *fn, tt.want)
			}
		})
	}
}

func TestParseDefineTail(t *testing.T) {
	tests := []struct {
		name   string
		tail   string
		want   Function
		wantOK bool
	}{
		{name: "attributes", tail: "unnamed_addr #0 ", want: Function{Attrs: "unnamed_addr #0"}, wantOK: true},
		{name: "nothing", tail: "", wantOK: true},
		{name: "a section", tail: `#0 section "xdp" `, want: Function{Attrs: "#0", Section: "xdp"}, wantOK: true},
		{name: "a section and metadata", tail: `#0 section "kprobe/x" !dbg !5 `,
			want:   Function{Attrs: "#0", Section: "kprobe/x", Metadata: Attachments{{Key: "dbg", Value: "!5"}}},
			wantOK: true},
		{name: "metadata", tail: "#1 !dbg !3 ", want: Function{Attrs: "#1", Metadata: Attachments{{Key: "dbg", Value: "!3"}}},
			wantOK: true},
		{name: "quoted text", tail: `"frame-pointer"="all" section "a b"`,
			want: Function{Attrs: `"frame-pointer"="all"`, Section: "a b"}, wantOK: true},
		{name: "comdat", tail: "#0 comdat"},
		{name: "comdat with a name", tail: "#0 comdat($f)"},
		{name: "align after the section", tail: `#0 section "x" align 16`},
		{name: "personality", tail: "personality ptr @p"},
		{name: "an unquoted section", tail: "section xdp"},
		{name: "text after metadata", tail: "!dbg !5 #0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := &Function{}
			if ok := parseDefineTail(fn, tt.tail); ok != tt.wantOK {
				t.Fatalf("parseDefineTail(%q) = %v, want %v", tt.tail, ok, tt.wantOK)
			}
			if tt.wantOK && !reflect.DeepEqual(*fn, tt.want) {
				t.Errorf("parseDefineTail(%q) read %+v, want %+v", tt.tail, *fn, tt.want)
			}
		})
	}
}

func TestParseFunctionBody(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantLabels []string
		wantOps    [][]string // per block
	}{
		{
			name:       "labels",
			body:       "entry:\n  ret void\nexit:\n  unreachable",
			wantLabels: []string{"entry", "exit"},
			wantOps:    [][]string{{"ret"}, {"unreachable"}},
		},
		{
			name:       "call",
			body:       "entry:\n  call void @foo(i32 %0)\n  ret void",
			wantLabels: []string{"entry"},
			wantOps:    [][]string{{"call", "ret"}},
		},
		{
			name:       "getelementptr",
			body:       "entry:\n  %1 = getelementptr inbounds %struct.task, ptr %0, i32 0, i32 1\n  ret void",
			wantLabels: []string{"entry"},
			wantOps:    [][]string{{"getelementptr", "ret"}},
		},
		{
			name:       "alloca",
			body:       "entry:\n  %0 = alloca i32, align 4\n  ret void",
			wantLabels: []string{"entry"},
			wantOps:    [][]string{{"alloca", "ret"}},
		},
		{
			name: "labels as LLVM prints them, with predecessors, numbered, and quoted",
			body: "entry:\n  br i1 %c, label %5, label %\"a b\"\n\n5:                                                ; preds = %entry\n" +
				"  br label %\"a b\"\n\n\"a b\":                                            ; preds = %5, %entry\n  ret void",
			wantLabels: []string{"entry", "5", `"a b"`},
			wantOps:    [][]string{{"br"}, {"br"}, {"ret"}},
		},
		{
			name:       "comments and blank lines, which are not kept",
			body:       "entry:\n  ; this is a comment\n\n  store i32 0, ptr %0\n  ret void",
			wantLabels: []string{"entry"},
			wantOps:    [][]string{{"store", "ret"}},
		},
		{
			name:       "a brace in a string",
			body:       "entry:\n  call void asm sideeffect \"}\", \"\"()\n  br label %exit\nexit:\n  ret void",
			wantLabels: []string{"entry", "exit"},
			wantOps:    [][]string{{"call", "br"}, {"ret"}},
		},
		{
			name: "a switch, whose cases LLVM writes one to a line",
			body: "entry:\n  switch i16 %x, label %d [\n    i16 2048, label %a\n    i16 2, label %d\n  ], !dbg !5\n" +
				"a:\n  ret void\nd:\n  ret void",
			wantLabels: []string{"entry", "a", "d"},
			wantOps:    [][]string{{"switch"}, {"ret"}, {"ret"}},
		},
		{
			name:       "a switch without cases",
			body:       "entry:\n  switch i16 %x, label %d [\n  ]\nd:\n  ret void",
			wantLabels: []string{"entry", "d"},
			wantOps:    [][]string{{"switch"}, {"ret"}},
		},
		{
			name:       "a debug record",
			body:       "entry:\n    #dbg_value(ptr %0, !1, !DIExpression(), !2)\n  ret void",
			wantLabels: []string{"entry"},
			wantOps:    [][]string{{"#dbg_value", "ret"}},
		},
		{
			name:       "instructions before any label",
			body:       "  ret void",
			wantLabels: []string{""},
			wantOps:    [][]string{{"ret"}},
		},
		{
			name: "instruction kinds across blocks",
			body: "entry:\n  %0 = alloca [16 x i8], align 4\n  %1 = getelementptr inbounds i8, ptr %0, i32 0\n" +
				"  call void @llvm.memset.p0.i64(ptr %1, i8 0, i64 16, i1 false)\n  ; done with init\n  br label %exit\n" +
				"exit:\n  ret void",
			wantLabels: []string{"entry", "exit"},
			wantOps:    [][]string{{"alloca", "getelementptr", "call", "br"}, {"ret"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse("define void @f() {\n" + tt.body + "\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			var labels []string
			var ops [][]string
			for _, block := range m.Functions[0].Blocks {
				labels = append(labels, block.Label)
				var o []string
				for _, inst := range block.Instructions {
					o = append(o, inst.Op)
				}
				ops = append(ops, o)
			}
			if !slices.Equal(labels, tt.wantLabels) {
				t.Errorf("labels = %q, want %q", labels, tt.wantLabels)
			}
			if !reflect.DeepEqual(ops, tt.wantOps) {
				t.Errorf("opcodes = %q, want %q", ops, tt.wantOps)
			}
		})
	}
}

func TestParseTypesAndMeta(t *testing.T) {
	tests := []struct {
		name  string
		input string
		check func(*testing.T, *Module)
	}{
		{
			name:  "coreFieldExistsIR",
			input: coreFieldExistsIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.TypeDefs) != 1 {
					t.Fatalf("TypeDefs = %d, want 1", len(m.TypeDefs))
				}
				decls := declaresOf(m)
				if len(decls) != 1 {
					t.Fatalf("declares = %d, want 1", len(decls))
				}
				if decls[0].Name != "main.bpfCoreFieldExists" {
					t.Errorf("Declare name = %q", decls[0].Name)
				}
			},
		},
		{
			name:  "metadataIR",
			input: metadataIR,
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.MetadataNodes) != 8 {
					t.Fatalf("MetadataNodes = %d, want 8", len(m.MetadataNodes))
				}
				if m.MetadataNodes[0].Kind != "DICompositeType" {
					t.Errorf("metadata[0] kind = %q", m.MetadataNodes[0].Kind)
				}
			},
		},
		{
			name:  "named metadata",
			input: "!llvm.dbg.cu = !{!0}\n",
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.NamedMetadata) != 1 {
					t.Fatalf("NamedMetadata = %d, want 1", len(m.NamedMetadata))
				}
				if m.NamedMetadata[0].Name != "llvm.dbg.cu" {
					t.Errorf("Name = %q", m.NamedMetadata[0].Name)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.input)
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			tt.check(t, m)
		})
	}
}

func TestParseEdgeCases(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		wantErr bool
		check   func(*testing.T, *Module)
	}{
		{
			name:  "comment line",
			input: "; this is a comment\n",
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if !hasEntryWithKind(m, TopComment, "this is a comment") {
					t.Error("comment not preserved")
				}
			},
		},
		{
			name:    "debug record outside a function",
			input:   "#dbg_value(!0, !1, !2)\n",
			wantErr: true,
		},
		{
			name:    "a switch whose cases do not end",
			input:   "define void @f(i32 %x) {\n  switch i32 %x, label %d [\n    i32 1, label %d\n}\n",
			wantErr: true,
		},
		{
			name:    "metadata line without equals",
			input:   "!0\n",
			wantErr: true,
		},
		{
			name:    "unrecognized line",
			input:   "this is not valid IR\n",
			wantErr: true,
		},
		{
			name:  "llvm intrinsic global treated as comment",
			input: "@llvm.used = appending global [1 x ptr] [ptr @f]\n",
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if len(m.Globals) != 0 {
					t.Errorf("Globals = %d, want 0", len(m.Globals))
				}
			},
		},
		{
			name:    "global line that is not a global",
			input:   "@foo bar = global i32 0\n",
			wantErr: true,
		},
		{
			name:    "declare without a function name",
			input:   "declare void f()\n",
			wantErr: true,
		},
		{
			name:    "instruction that is not one of LLVM's",
			input:   "define void @f() {\nentry:\n  frobnicate i32 0\n  ret void\n}\n",
			wantErr: true,
		},
		{
			name:    "call whose arguments tinybpf does not find",
			input:   "define void @f() {\nentry:\n  call void @g\n  ret void\n}\n",
			wantErr: true,
		},
		{
			name:    "define without @ sign",
			input:   "define i32 no_at() {\n}\n",
			wantErr: true,
		},
		{
			name:    "define without a body",
			input:   "define void @f()\n}\n",
			wantErr: true,
		},
		{
			name:    "body without its closing brace",
			input:   "define void @f() {\nentry:\n  ret void\n",
			wantErr: true,
		},
		{
			name:  "blank lines",
			input: "\n\n\n",
			check: func(t *testing.T, m *Module) {
				t.Helper()
				if countEntriesOfKind(m, TopBlank) != 4 {
					t.Errorf("blanks = %d, want 4", countEntriesOfKind(m, TopBlank))
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := Parse(tt.input)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			if tt.check != nil {
				tt.check(t, m)
			}
		})
	}
}

func TestParserParseHeader(t *testing.T) {
	tests := []struct {
		name     string
		line     string
		wantKind TopLevelKind
		want     Module // the header fields the line sets
		wantNone bool
	}{
		{name: "source file name", line: `source_filename = "main.go"`, wantKind: TopSourceFilename, want: Module{}},
		{name: "data layout", line: `target datalayout = "e-m:e"`, wantKind: TopDataLayout, want: Module{DataLayout: "e-m:e"}},
		{name: "triple", line: `target triple = "bpf"`, wantKind: TopTriple, want: Module{Triple: "bpf"}},
		{name: "data layout with text after it", line: `target datalayout = "e-m:e" x`, wantNone: true},
		{name: "module asm, which parseModuleAsm reads", line: `module asm ".section .comment"`, wantNone: true},
		{name: "not a header line", line: `@x = global i32 0`, wantNone: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &parser{mod: &Module{}}
			if got := p.parseHeader("  "+tt.line, tt.line); got == tt.wantNone {
				t.Fatalf("parseHeader() = %v, want %v", got, !tt.wantNone)
			}
			if tt.wantNone {
				if len(p.mod.Entries) != 0 {
					t.Errorf("parseHeader() recorded %v, want nothing", p.mod.Entries)
				}
				return
			}
			want := []TopLevelEntry{{Kind: tt.wantKind}}
			if tt.wantKind == TopSourceFilename {
				want[0].Raw = "  " + tt.line
			}
			if !reflect.DeepEqual(p.mod.Entries, want) {
				t.Errorf("entries = %+v, want %+v", p.mod.Entries, want)
			}
			if p.mod.DataLayout != tt.want.DataLayout || p.mod.Triple != tt.want.Triple {
				t.Errorf("header = %q, %q, want %q, %q", p.mod.DataLayout, p.mod.Triple, tt.want.DataLayout, tt.want.Triple)
			}
		})
	}
}

func TestParserParseModuleAsm(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantRaw  string // the entry's text; "" for an error
		wantNext int    // the line the parser goes on to
	}{
		{name: "a string on its line, as LLVM 22 writes it", input: "module asm \".text\"\nmodule asm \".data\"",
			wantRaw: `module asm ".text"`, wantNext: 1},
		{name: "strings a line each, as LLVM 23 writes them",
			input:   "module asm\n    \".section .comment\"\n    \".asciz \\22x\\22\"\n\ndefine void @f() {",
			wantRaw: "module asm\n    \".section .comment\"\n    \".asciz \\22x\\22\"", wantNext: 3},
		{name: "no string", input: "module asm\n@x = global i32 0"},
		{name: "not a string", input: "module asm .text"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &parser{lines: strings.Split(tt.input, "\n"), mod: &Module{}}
			err := p.parseModuleAsm()
			if tt.wantRaw == "" {
				if err == nil {
					t.Fatalf("parseModuleAsm() read %v, want an error", p.mod.Entries)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			want := []TopLevelEntry{{Kind: TopModuleAsm, Raw: tt.wantRaw}}
			if !reflect.DeepEqual(p.mod.Entries, want) || p.pos != tt.wantNext {
				t.Errorf("entries = %v at line %d, want %v at line %d", p.mod.Entries, p.pos, want, tt.wantNext)
			}
		})
	}
}

func TestParseTypeDef(t *testing.T) {
	tests := []struct {
		name     string
		trimmed  string
		wantName string
		wantType string // "" for none
		wantErr  bool
	}{
		{"struct with fields", `%main.bpfMapDef = type { i32, i32, ptr }`, "%main.bpfMapDef", "{ i32, i32, ptr }", false},
		{"opaque type", `%opaque = type opaque`, "%opaque", "", false},
		{"empty struct", `%empty = type {}`, "%empty", "{}", false},
		{"nested array field", `%s = type { i32, [16 x i8] }`, "%s", "{ i32, [16 x i8] }", false},
		{"packed struct", `%p = type <{ i8, i32 }>`, "%p", "<{ i8, i32 }>", false},
		{"quoted name", `%"bpf.Map[uint32, uint64]" = type { ptr }`, `%"bpf.Map[uint32, uint64]"`, "{ ptr }", false},
		{"a type tinybpf does not read", `%t = type { i32, token }`, "", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			td, err := parseTypeDef(tt.trimmed)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseTypeDef(%q) error = %v, want error %v", tt.trimmed, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			got := ""
			if td.Type != nil {
				got = td.Type.String()
			}
			if td.Name != tt.wantName || got != tt.wantType {
				t.Errorf("parseTypeDef(%q) = %q, %q, want %q, %q", tt.trimmed, td.Name, got, tt.wantName, tt.wantType)
			}
		})
	}
}

func TestParseGlobal(t *testing.T) {
	tests := []struct {
		name        string
		trimmed     string
		wantErr     bool
		wantName    string
		wantSection string
		wantAlign   int
		wantMetaLen int
	}{
		{
			name:    "error for single @",
			trimmed: "@",
			wantErr: true,
		},
		{
			name:    "error for name only no equals",
			trimmed: "@foo",
			wantErr: true,
		},
		{
			name:    "error for missing equals",
			trimmed: "@foo global i32 0",
			wantErr: true,
		},
		{
			name:      "simple global",
			trimmed:   "@main.counter = global i64 42, align 8",
			wantName:  "main.counter",
			wantAlign: 8,
		},
		{
			name:        "global with section",
			trimmed:     `@_license = global [4 x i8] c"GPL\00", section "license", align 1`,
			wantName:    "_license",
			wantSection: "license",
			wantAlign:   1,
		},
		{
			name:        "global with metadata",
			trimmed:     `@main.events = global %main.bpfMapDef { i32 27 }, section ".maps", align 4 !dbg !5`,
			wantName:    "main.events",
			wantSection: ".maps",
			wantAlign:   4,
			wantMetaLen: 1,
		},
		{
			name:      "quoted name, as TinyGo gives the data it generates",
			trimmed:   `@"main$alloc.1" = internal global [2 x ptr] [ptr null, ptr @main.parse], align 8`,
			wantName:  "main$alloc.1",
			wantAlign: 8,
		},
		{
			name:    "error for an empty name after @",
			trimmed: "@ = global i32 0",
			wantErr: true,
		},
		{
			name:      "declaration",
			trimmed:   `@x = external global i32, align 4`,
			wantName:  "x",
			wantAlign: 4,
		},
		{
			name:        "CO-RE relocation, as LLVM's BPF passes give it",
			trimmed:     `@"llvm.task_struct:0:0$0:0" = external global i64, !llvm.preserve.access.index !140 #0`,
			wantName:    "llvm.task_struct:0:0$0:0",
			wantMetaLen: 1,
		},
		{
			name:    "error for a type it does not read",
			trimmed: "@x = global 0",
			wantErr: true,
		},
		{
			name:    "error for a clause it does not read",
			trimmed: `@x = global i32 0, comdat`,
			wantErr: true,
		},
		{
			name:    "error for an alias",
			trimmed: "@a = alias i32, ptr @b",
			wantErr: true,
		},
		{
			name:    "error for an ifunc",
			trimmed: "@f = ifunc void (), ptr @resolver",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g, err := parseGlobal(tt.trimmed)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseGlobal(%q) error = %v, want error %v", tt.trimmed, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if g.Name != tt.wantName {
				t.Errorf("Name = %q, want %q", g.Name, tt.wantName)
			}
			if g.Section != tt.wantSection {
				t.Errorf("Section = %q, want %q", g.Section, tt.wantSection)
			}
			if g.Align != tt.wantAlign {
				t.Errorf("Align = %d, want %d", g.Align, tt.wantAlign)
			}
			if len(g.Metadata) != tt.wantMetaLen {
				t.Errorf("Metadata len = %d, want %d", len(g.Metadata), tt.wantMetaLen)
			}
		})
	}
}

func TestParseGlobalBody(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		wantLinkage string
		wantType    string
		wantInit    string
		wantTail    string
	}{
		{
			name:        "empty",
			input:       "",
			wantLinkage: "",
			wantType:    "",
			wantInit:    "",
		},
		{
			name:        "zeroinitializer after type",
			input:       "global i64 zeroinitializer",
			wantLinkage: "global",
			wantType:    "i64",
			wantInit:    "zeroinitializer",
		},
		{
			name:        "string with a brace and a comma in a struct",
			input:       `internal global %main.ops { [4 x i8] c"a,}\00" }, section ".struct_ops.link"`,
			wantLinkage: "internal global",
			wantType:    "%main.ops",
			wantInit:    `{ [4 x i8] c"a,}\00" }`,
			wantTail:    `, section ".struct_ops.link"`,
		},
		{
			name:        "literal struct type",
			input:       "global { ptr, ptr } zeroinitializer, align 8",
			wantLinkage: "global",
			wantType:    "{ ptr, ptr }",
			wantInit:    "zeroinitializer",
			wantTail:    ", align 8",
		},
		{
			name:        "braces initializer",
			input:       "global %main.bpfMapDef { i32 27, i32 0 }",
			wantLinkage: "global",
			wantType:    "%main.bpfMapDef",
			wantInit:    "{ i32 27, i32 0 }",
		},
		{
			name:        "brackets initializer",
			input:       "constant [4 x i32] [i32 1, i32 2, i32 3, i32 4]",
			wantLinkage: "constant",
			wantType:    "[4 x i32]",
			wantInit:    "[i32 1, i32 2, i32 3, i32 4]",
		},
		{
			name:        "c-string",
			input:       `global [4 x i8] c"GPL\00"`,
			wantLinkage: "global",
			wantType:    "[4 x i8]",
			wantInit:    `c"GPL\00"`,
		},
		{
			name:        "simple value with comma",
			input:       "global i64 42, align 8",
			wantLinkage: "global",
			wantType:    "i64",
			wantInit:    "42",
			wantTail:    ", align 8",
		},
		{
			name:        "simple value no comma",
			input:       "global i32 0",
			wantLinkage: "global",
			wantType:    "i32",
			wantInit:    "0",
		},
		{
			name:        "bool",
			input:       "global i1 true, align 1",
			wantLinkage: "global",
			wantType:    "i1",
			wantInit:    "true",
			wantTail:    ", align 1",
		},
		{
			name:        "constant expression with commas",
			input:       "global ptr getelementptr inbounds (i8, ptr @buf, i64 4), align 8",
			wantLinkage: "global",
			wantType:    "ptr",
			wantInit:    "getelementptr inbounds (i8, ptr @buf, i64 4)",
			wantTail:    ", align 8",
		},
		{
			name:        "packed struct",
			input:       "global <{ i8, i32 }> <{ i8 1, i32 2 }>",
			wantLinkage: "global",
			wantType:    "<{ i8, i32 }>",
			wantInit:    "<{ i8 1, i32 2 }>",
		},
		{
			name:        "private unnamed_addr global",
			input:       "private unnamed_addr global i32 99",
			wantLinkage: "private unnamed_addr global",
			wantType:    "i32",
			wantInit:    "99",
		},
		{
			name:        "no linkage",
			input:       "i32 42",
			wantLinkage: "",
			wantType:    "i32",
			wantInit:    "42",
		},
		{
			name:        "declaration with attributes",
			input:       "external global i64, align 8",
			wantLinkage: "external global",
			wantType:    "i64",
			wantInit:    "",
			wantTail:    ", align 8",
		},
		{
			name:        "declaration with an attribute group",
			input:       "external global i64 #0",
			wantLinkage: "external global",
			wantType:    "i64",
			wantTail:    "#0",
		},
		{
			name:        "declaration",
			input:       "external global i32",
			wantLinkage: "external global",
			wantType:    "i32",
			wantInit:    "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			linkage, typeName, init, tail := parseGlobalBody(tt.input)
			if linkage != tt.wantLinkage {
				t.Errorf("linkage = %q, want %q", linkage, tt.wantLinkage)
			}
			if typeName != tt.wantType {
				t.Errorf("typeName = %q, want %q", typeName, tt.wantType)
			}
			if init != tt.wantInit {
				t.Errorf("init = %q, want %q", init, tt.wantInit)
			}
			if tail != tt.wantTail {
				t.Errorf("tail = %q, want %q", tail, tt.wantTail)
			}
		})
	}
}

func TestParseGlobalTail(t *testing.T) {
	tests := []struct {
		name string
		tail string
		want *Global
		ok   bool
	}{
		{name: "empty", tail: "", want: &Global{}, ok: true},
		{name: "align", tail: ", align 8", want: &Global{Align: 8}, ok: true},
		{
			name: "section, align, and metadata",
			tail: `, section ".maps", align 4, !dbg !5`,
			want: &Global{Section: ".maps", Align: 4, Metadata: Attachments{{Key: "dbg", Value: "!5"}}},
			ok:   true,
		},
		{name: "unquoted section", tail: ", section maps", want: &Global{}},
		{name: "align without a value", tail: ", align", want: &Global{}},
		{name: "align not a number", tail: ", align x", want: &Global{}},
		{name: "a clause it does not read", tail: ", comdat", want: &Global{}},
		{
			name: "attribute group after the metadata",
			tail: ", !llvm.preserve.access.index !140 #0",
			want: &Global{Metadata: Attachments{{Key: "llvm.preserve.access.index", Value: "!140"}}, Attrs: "#0"},
			ok:   true,
		},
		{name: "attribute group alone", tail: "#0", want: &Global{Attrs: "#0"}, ok: true},
		{name: "text after the metadata", tail: ", !dbg !5 x", want: &Global{Metadata: Attachments{{Key: "dbg", Value: "!5"}}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := &Global{}
			if ok := parseGlobalTail(g, tt.tail); ok != tt.ok {
				t.Fatalf("parseGlobalTail(%q) = %v, want %v", tt.tail, ok, tt.ok)
			}
			if tt.ok && !reflect.DeepEqual(g, tt.want) {
				t.Errorf("got %+v, want %+v", g, tt.want)
			}
		})
	}
}

func TestConsumeLinkage(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantLink string
		wantRest string
	}{
		{"private unnamed_addr global", "private unnamed_addr global i32 0", "private unnamed_addr global", "i32 0"},
		{"private unnamed_addr constant", "private unnamed_addr constant i8 1", "private unnamed_addr constant", "i8 1"},
		{"internal unnamed_addr global", "internal unnamed_addr global i32 0", "internal unnamed_addr global", "i32 0"},
		{"internal unnamed_addr constant", "internal unnamed_addr constant i32 0", "internal unnamed_addr constant", "i32 0"},
		{"internal global", "internal global i32 0", "internal global", "i32 0"},
		{"internal constant", "internal constant i32 0", "internal constant", "i32 0"},
		{"global", "global i32 0", "global", "i32 0"},
		{"constant", "constant i32 0", "constant", "i32 0"},
		{"external global", "external global i32 0", "external global", "i32 0"},
		{"external constant", "external constant i32 0", "external constant", "i32 0"},
		{"local_unnamed_addr global", "local_unnamed_addr global i32 0", "local_unnamed_addr global", "i32 0"},
		{"extern_weak global", "extern_weak global i8, section \".ksyms\"", "extern_weak global", "i8, section \".ksyms\""},
		{"weak dso_local hidden global", "weak dso_local hidden global i32 0", "weak dso_local hidden global", "i32 0"},
		{"no match", "something else", "", "something else"},
		{"empty", "", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			link, rest := consumeLinkage(tt.input)
			if link != tt.wantLink {
				t.Errorf("linkage = %q, want %q", link, tt.wantLink)
			}
			if rest != tt.wantRest {
				t.Errorf("rest = %q, want %q", rest, tt.wantRest)
			}
		})
	}
}

func TestParseDeclare(t *testing.T) {
	tests := []struct {
		name         string
		trimmed      string
		wantName     string
		wantRetAttrs string
		wantRet      string
		wantParams   string
		wantAttrs    string
		wantSection  string
		wantMeta     Attachments
		wantErr      bool
	}{
		{
			name:         "a kfunc's prototype, as clang writes it",
			trimmed:      `declare !dbg !80 extern_weak ptr @bpf_task_from_pid(i32 noundef) #2 section ".ksyms"`,
			wantName:     "bpf_task_from_pid",
			wantRetAttrs: "extern_weak",
			wantRet:      "ptr",
			wantParams:   "i32 noundef",
			wantAttrs:    "#2",
			wantSection:  ".ksyms",
			wantMeta:     Attachments{{Key: "dbg", Value: "!80"}},
		},
		{
			name:    "a clause tinybpf does not read",
			trimmed: "declare void @f() #0 comdat",
			wantErr: true,
		},
		{
			name:       "normal with params",
			trimmed:    "declare i32 @main.bpfCoreFieldExists(ptr, ptr)",
			wantName:   "main.bpfCoreFieldExists",
			wantRet:    "i32",
			wantParams: "ptr, ptr",
		},
		{
			name:       "quoted name",
			trimmed:    `declare i64 @"github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid"(ptr) #0`,
			wantName:   "github.com/kyleseneker/tinybpf/bpf.GetCurrentPidTgid",
			wantRet:    "i64",
			wantParams: "ptr",
			wantAttrs:  "#0",
		},
		{
			name:         "return attributes",
			trimmed:      "declare noalias nonnull ptr @runtime.alloc(i64, ptr, ptr) #0",
			wantName:     "runtime.alloc",
			wantRetAttrs: "noalias nonnull",
			wantRet:      "ptr",
			wantParams:   "i64, ptr, ptr",
			wantAttrs:    "#0",
		},
		{
			name:    "missing @ sign",
			trimmed: "declare void something()",
			wantErr: true,
		},
		{
			name:       "void return type",
			trimmed:    "declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)",
			wantName:   "llvm.memset.p0.i64",
			wantRet:    "void",
			wantParams: "ptr, i8, i64, i1",
		},
		{
			name:     "no params",
			trimmed:  "declare void @unused_func()",
			wantName: "unused_func",
			wantRet:  "void",
		},
		{
			name:       "attribute with parentheses after the params",
			trimmed:    "declare void @f(ptr) memory(none)",
			wantName:   "f",
			wantRet:    "void",
			wantParams: "ptr",
			wantAttrs:  "memory(none)",
		},
		{
			name:       "param attribute with parentheses",
			trimmed:    "declare ptr @f(ptr dereferenceable(8), i64) #1",
			wantName:   "f",
			wantRet:    "ptr",
			wantParams: "ptr dereferenceable(8), i64",
			wantAttrs:  "#1",
		},
		{
			name:    "no return type",
			trimmed: "declare @f()",
			wantErr: true,
		},
		{
			name:    "metadata and no return type",
			trimmed: "declare !A !0@0()",
			wantErr: true,
		},
		{
			name:    "text between the type and the name",
			trimmed: "declare i32 x @f()",
			wantErr: true,
		},
		{
			name:    "no parameter list",
			trimmed: "declare void @f",
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := parseDeclare(tt.trimmed)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseDeclare(%q) error = %v, want error %v", tt.trimmed, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if d.Name != tt.wantName {
				t.Errorf("Name = %q, want %q", d.Name, tt.wantName)
			}
			if d.RetAttrs != tt.wantRetAttrs || d.RetType != tt.wantRet {
				t.Errorf("RetAttrs, RetType = %q, %q, want %q, %q", d.RetAttrs, d.RetType, tt.wantRetAttrs, tt.wantRet)
			}
			if d.Params != tt.wantParams || d.Attrs != tt.wantAttrs {
				t.Errorf("Params, Attrs = %q, %q, want %q, %q", d.Params, d.Attrs, tt.wantParams, tt.wantAttrs)
			}
			if d.Section != tt.wantSection || !reflect.DeepEqual(d.Metadata, tt.wantMeta) {
				t.Errorf("Section, Metadata = %q, %v, want %q, %v", d.Section, d.Metadata, tt.wantSection, tt.wantMeta)
			}
		})
	}
}

func TestParseSectionTail(t *testing.T) {
	tests := []struct {
		name                   string
		tail                   string
		wantAttrs, wantSection string
		wantOK                 bool
	}{
		{name: "attributes", tail: "unnamed_addr #0", wantAttrs: "unnamed_addr #0", wantOK: true},
		{name: "nothing", tail: "", wantOK: true},
		{name: "a section", tail: `#0 section ".ksyms"`, wantAttrs: "#0", wantSection: ".ksyms", wantOK: true},
		{name: "a section with a space", tail: `section "a b"`, wantSection: "a b", wantOK: true},
		{name: "comdat", tail: "#0 comdat"},
		{name: "align after the section", tail: `#0 section "x" align 16`},
		{name: "an unquoted section", tail: "section xdp"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, section, ok := parseSectionTail(tt.tail)
			if ok != tt.wantOK || attrs != tt.wantAttrs || section != tt.wantSection {
				t.Errorf("parseSectionTail(%q) = %q, %q, %v; want %q, %q, %v", tt.tail, attrs, section, ok,
					tt.wantAttrs, tt.wantSection, tt.wantOK)
			}
		})
	}
}

func TestParseAttrGroup(t *testing.T) {
	tests := []struct {
		name     string
		trimmed  string
		wantID   string
		wantBody string
		wantErr  bool
	}{
		{
			name:     "simple",
			trimmed:  `attributes #0 = { nounwind }`,
			wantID:   "0",
			wantBody: " nounwind ",
		},
		{
			name:     "with target features",
			trimmed:  `attributes #4 = { "target-cpu"="generic" "target-features"="+neon" }`,
			wantID:   "4",
			wantBody: ` "target-cpu"="generic" "target-features"="+neon" `,
		},
		{
			name:    "multi-digit ID",
			trimmed: `attributes #12 = { nounwind }`,
			wantID:  "12",
		},
		{
			name:    "no braces",
			trimmed: `attributes #1 = nounwind`,
			wantErr: true,
		},
		{
			name:    "no ID",
			trimmed: `attributes # = { nounwind }`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ag, err := parseAttrGroup(tt.trimmed)
			if (err != nil) != tt.wantErr {
				t.Fatalf("parseAttrGroup(%q) error = %v, want error %v", tt.trimmed, err, tt.wantErr)
			}
			if err != nil {
				return
			}
			if ag.ID != tt.wantID {
				t.Errorf("ID = %q, want %q", ag.ID, tt.wantID)
			}
			if tt.wantBody != "" && ag.Body != tt.wantBody {
				t.Errorf("Body = %q, want %q", ag.Body, tt.wantBody)
			}
		})
	}
}

func TestHeaderValue(t *testing.T) {
	tests := []struct {
		name    string
		trimmed string
		key     string
		want    string
		wantOK  bool
	}{
		{"triple", `target triple = "bpf"`, "target triple", "bpf", true},
		{"data layout", `target datalayout = "e-m:e-p:64:64"`, "target datalayout", "e-m:e-p:64:64", true},
		{"empty value", `target triple = ""`, "target triple", "", true},
		{"another key", `target triple = "bpf"`, "target datalayout", "", false},
		{"no quotes", "target triple = bpf", "target triple", "", false},
		{"no closing quote", `target triple = "bpf`, "target triple", "", false},
		{"text after the value", `target triple = "bpf" x`, "target triple", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got string
			if ok := headerValue(tt.trimmed, tt.key, &got); ok != tt.wantOK || got != tt.want {
				t.Errorf("headerValue(%q, %q) = %q, %v, want %q, %v", tt.trimmed, tt.key, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestBlockLabel(t *testing.T) {
	tests := []struct {
		trimmed     string
		want        string
		wantComment string
		wantOK      bool
	}{
		{"entry:", "entry", "", true},
		{"bb.1:", "bb.1", "", true},
		{"bb-2:", "bb-2", "", true},
		{"my_label:", "my_label", "", true},
		{"LABEL:", "LABEL", "", true},
		{"5:", "5", "", true},
		{"lookup.next:      ; preds = %entry", "lookup.next", "      ; preds = %entry", true},
		{"12:  ; preds = %8, %4", "12", "  ; preds = %8, %4", true},
		{`"a b":`, `"a b"`, "", true},
		{`"main$x":  ; preds = %0`, `"main$x"`, "  ; preds = %0", true},
		{"", "", "", false},
		{"x", "", "", false},
		{":", "", "", false},
		{"foo bar:", "", "", false},
		{"foo@bar:", "", "", false},
		{"foo: bar", "", "", false},
		{"store i32 0, ptr %x, align 4", "", "", false},
		{"%1 = load i32, ptr %x", "", "", false},
		{"; preds = %entry", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.trimmed, func(t *testing.T) {
			got, comment, ok := blockLabel(tt.trimmed)
			if got != tt.want || comment != tt.wantComment || ok != tt.wantOK {
				t.Errorf("blockLabel(%q) = %q, %q, %v, want %q, %q, %v", tt.trimmed, got, comment, ok, tt.want,
					tt.wantComment, tt.wantOK)
			}
		})
	}
}

func TestExtractMetadataID(t *testing.T) {
	tests := []struct {
		name string
		line string
		want int
	}{
		{"single digit", "!0 = !{}", 0},
		{"multi digit", "!42 = !{}", 42},
		{"large number", "!999 = !{}", 999},
		{"with tabs before equals", "!5\t= !{}", 5},
		{"with spaces before equals", "!7   = !{}", 7},
		{"missing bang", "0 = !{}", -1},
		{"named metadata", "!llvm.dbg.cu = !{!0}", -1},
		{"no equals sign", "!0 !{}", -1},
		{"too short", "!", -1},
		{"empty", "", -1},
		{"single digit no space", "!3=!{}", 3},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractMetadataID(tt.line)
			if got != tt.want {
				t.Errorf("extractMetadataID(%q) = %d, want %d", tt.line, got, tt.want)
			}
		})
	}
}

// FuzzParse checks that Serialize writes what Parse reads so that Parse reads it again, and Serialize writes it the
// same.
func FuzzParse(f *testing.F) {
	f.Add(testutil.ReadFixture(f, "minimal.ll"))
	f.Add(mapAndHelperIR)
	f.Add(coreGEPIR)
	f.Add(coreFieldExistsIR)
	f.Add(metadataIR)
	f.Add(datasectionsIR)
	f.Add(runtimeAndAllocIR)
	f.Add(cleanupIR)
	f.Add(testutil.SampleIR("my_program"))
	f.Add("this is not llvm ir\n")
	f.Add("")
	f.Add("define @0\n}")

	f.Fuzz(func(t *testing.T, input string) {
		m, err := Parse(input)
		if err != nil {
			return
		}
		out := Serialize(m)
		again, err := Parse(out)
		if err != nil {
			t.Fatalf("Parse(Serialize(Parse(%q))): %v\nwritten: %q", input, err, out)
		}
		if second := Serialize(again); second != out {
			t.Fatalf("Serialize(Parse(%q)) does not settle:\nfirst:  %q\nsecond: %q", input, out, second)
		}
	})
}

// declaresOf returns the declarations among m's entries.
func declaresOf(m *Module) []*Declare {
	var decls []*Declare
	for _, e := range m.Entries {
		if e.Kind == TopDeclare {
			decls = append(decls, e.Declare)
		}
	}
	return decls
}
