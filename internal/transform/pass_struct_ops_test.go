package transform

import (
	"cmp"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// structOpsIR is TinyGo's output for a sched_ext_ops variable that main declares with bpf.StructOps, with the
// variable's type and the call's argument filled in by each test.
const structOpsIR = `%main.bpfCoreSchedExtOps = type { [128 x i8] }

@main.minimalSched = internal global %main.bpfCoreSchedExtOps { [128 x i8] c"minimal" }, align 1, !dbg !0
@main.count = internal global i64 0, align 8

declare void @"github.com/kyleseneker/tinybpf/bpf.StructOps"(ptr, ptr)

define internal void @main.main(ptr %context) {
entry:
  call void @"github.com/kyleseneker/tinybpf/bpf.StructOps"(ARG, ptr undef)
  ret void
}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "main.minimalSched", linkageName: "main.minimalSched", scope: !9, file: !9, type: TYPE, isLocal: false, isDefinition: true)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreSchedExtOps", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 1024, elements: !{})
!4 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
!9 = !DIFile(filename: "x.go", directory: "/")
`

func TestStructOpsModule(t *testing.T) {
	tests := []struct {
		name        string
		arg         string
		typ         string
		wantSection string
		wantVarType string
		wantStruct  string // the struct's debug info
		wantErr     string
	}{
		{
			// The variable's struct has the typedef's name, which the variable no longer reaches it through.
			name:        "typedef of a struct",
			arg:         "ptr @main.minimalSched",
			typ:         "!2",
			wantSection: structOpsSection,
			wantVarType: "!10",
			wantStruct: `!10 = !DICompositeType(tag: DW_TAG_structure_type, size: 1024, elements: !{}, ` +
				`name: "main.bpfCoreSchedExtOps")`,
		},
		{
			name:        "struct",
			arg:         "ptr @main.minimalSched",
			typ:         "!3",
			wantSection: structOpsSection,
			wantVarType: "!3",
			wantStruct:  "!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 1024, elements: !{})\n",
		},
		{
			name:    "not a package-level variable",
			arg:     "ptr %context",
			typ:     "!2",
			wantErr: "takes the address of a package-level variable",
		},
		{
			name:    "not a struct",
			arg:     "ptr @main.minimalSched",
			typ:     "!4",
			wantErr: "its type is not a struct",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := strings.NewReplacer("ARG", tt.arg, "TYPE", tt.typ).Replace(structOpsIR)
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			err = structOpsModule(m, nil, make(programSet))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var ops, count *ir.Global
			for _, g := range m.Globals {
				switch g.Name {
				case "main.minimalSched":
					ops = g
				case "main.count":
					count = g
				}
			}
			if ops.Section != tt.wantSection {
				t.Errorf("section = %q, want %q", ops.Section, tt.wantSection)
			}
			if count.Section != "" {
				t.Errorf("an undeclared variable got section %q", count.Section)
			}
			if !hasStructOps(m) {
				t.Error("hasStructOps = false, want true")
			}
			requireText(t, ir.Serialize(m), []string{"type: " + tt.wantVarType + ",", tt.wantStruct},
				[]string{`call void @"github.com/kyleseneker/tinybpf/bpf.StructOps"`})
		})
	}
}

func TestHasStructOps(t *testing.T) {
	tests := []struct {
		name    string
		globals []*ir.Global
		want    bool
	}{
		{"struct_ops variable", []*ir.Global{{Name: "a", Section: ".data"}, {Name: "ops", Section: structOpsSection}}, true},
		{"data only", []*ir.Global{{Name: "a", Section: ".data"}}, false},
		{"none", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := hasStructOps(&ir.Module{Globals: tt.globals}); got != tt.want {
				t.Errorf("hasStructOps() = %v, want %v", got, tt.want)
			}
		})
	}
}

// structOpsFuncsIR is TinyGo's output for a sched_ext_ops variable with function members, one set and one nil, and
// another variable that a test's IR defines.
const structOpsFuncsIR = `%main.bpfCoreSchedExtOps = type { { ptr, ptr }, { ptr, ptr }, [8 x i8] }

@main.ops = internal global %main.bpfCoreSchedExtOps { { ptr, ptr } { ptr null, ptr FUNC }, { ptr, ptr } zeroinitializer, [8 x i8] c"a,b}\00\00\00\00" }, align 8, !dbg !0

declare void @"github.com/kyleseneker/tinybpf/bpf.StructOps"(ptr, ptr)

define internal i32 @main.countRunning(ptr %ctx, PARAMS) unnamed_addr #0 !dbg !20 {
entry:
  call void @main.helper(ptr %context)
  ret i32 0
}

define internal void @main.helper(ptr %context) #0 {
entry:
  ret void
}

define internal void @main.main(ptr %context) {
entry:
  call void @"github.com/kyleseneker/tinybpf/bpf.StructOps"(ptr @main.ops, ptr undef)
  call void @"github.com/kyleseneker/tinybpf/bpf.StructOps"(ptr OTHER, ptr undef)
  ret void
}

attributes #0 = { nounwind }

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "main.ops", linkageName: "main.ops", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreSchedExtOps", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreSchedExtOps", size: 320, align: 64, elements: !4)
!4 = !{!5, !6, !7}
!5 = !DIDerivedType(tag: DW_TAG_member, name: "Running", baseType: !10, size: 128, align: 64)
!6 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !10, size: 128, align: 64, offset: 128)
!7 = !DIDerivedType(tag: DW_TAG_member, name: "Name", baseType: !14, size: 64, align: 8, offset: 256)
!9 = !DIFile(filename: "x.go", directory: "/")
!10 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !11)
!11 = !{!12, !13}
!12 = !DIDerivedType(tag: DW_TAG_member, name: "context", baseType: !15, size: 64, align: 64)
!13 = !DIDerivedType(tag: DW_TAG_member, name: "fn", baseType: !15, size: 64, align: 64, offset: 64)
!14 = !DICompositeType(tag: DW_TAG_array_type, baseType: !16, size: 64, align: 8, elements: !{})
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64, align: 64)
!16 = !DIBasicType(name: "uint8", size: 8, encoding: DW_ATE_unsigned)
!20 = distinct !DISubprogram(name: "main.countRunning", linkageName: "main.countRunning", scope: !9, file: !9, type: !21, unit: !100, spFlags: DISPFlagDefinition)
!21 = !DISubroutineType(types: !{})
` + debugUnit

func TestStructOpsModuleFunctions(t *testing.T) {
	tests := []struct {
		name     string
		fn       string
		params   string
		running  string // the debug type of the type's Running member, or "" for an unnamed function type
		other    string // the other variable main declares, or "" to declare the same one again
		ir       string // the other variable's IR
		sections map[string]string
		want     []string
		wantErr  string
	}{
		{
			name:   "function member",
			fn:     "@main.countRunning",
			params: "ptr %context",
			want: []string{
				`@main.ops = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr null, [8 x i8] c"a,b}\00\00\00\00" }, section ".struct_ops.link"`,
				`define i32 @countRunning(ptr %ctx) unnamed_addr #0 section "struct_ops/countRunning" !dbg !20 {`,
				`call void @main.helper(ptr undef)`,
				// The members laid out with one pointer each: name moves from bit 256 to 128, the struct to 192 bits.
				`!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreSchedExtOps", size: 192, align: 64, elements: !109)`,
				`!103 = !DIDerivedType(tag: DW_TAG_member, name: "Running", baseType: !104, size: 64, align: 64)`,
				`!104 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !21, size: 64, align: 64)`,
				`!105 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !107, size: 64, align: 64, offset: 64)`,
				`!106 = !DISubroutineType(types: !{null})`,
				`!107 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !106, size: 64, align: 64)`,
				`!108 = !DIDerivedType(tag: DW_TAG_member, name: "Name", baseType: !14, size: 64, align: 8, offset: 128)`,
				`!109 = !{!103, !105, !108}`,
			},
		},
		{
			name:    "function member of a type with a name",
			fn:      "@main.countRunning",
			params:  "ptr %context",
			running: "!30",
			ir:      "!30 = !DIDerivedType(tag: DW_TAG_typedef, name: \"main.operation\", baseType: !10)\n",
			want: []string{
				`@main.ops = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr null, [8 x i8] c"a,b}\00\00\00\00" }, section ".struct_ops.link"`,
				`!103 = !DIDerivedType(tag: DW_TAG_member, name: "Running", baseType: !104, size: 64, align: 64)`,
				`!104 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !21, size: 64, align: 64)`,
			},
		},
		{
			name:   "function member whose context has attributes, as from TinyGo 0.45",
			fn:     "@main.countRunning",
			params: "ptr readnone captures(none) %context",
			want: []string{
				`define i32 @countRunning(ptr %ctx) unnamed_addr #0 section "struct_ops/countRunning" !dbg !20 {`,
				`call void @main.helper(ptr undef)`,
			},
		},
		{
			name:     "function mapped to a sleepable program's section",
			fn:       "@main.countRunning",
			params:   "ptr %context",
			sections: map[string]string{"countRunning": "struct_ops.s/running"},
			want: []string{
				`@main.ops = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr null, [8 x i8] c"a,b}\00\00\00\00" }, section ".struct_ops.link"`,
				`define i32 @countRunning(ptr %ctx) unnamed_addr #0 section "struct_ops.s/running" !dbg !20 {`,
			},
		},
		{
			// extract-programs rejects the mapping, since the program is in another section.
			name:     "function mapped to the section of another type",
			fn:       "@main.countRunning",
			params:   "ptr %context",
			sections: map[string]string{"countRunning": "xdp"},
			want: []string{
				`define i32 @countRunning(ptr %ctx) unnamed_addr #0 section "struct_ops/countRunning" !dbg !20 {`,
			},
		},
		{
			name:   "another variable of the type, with the same function and one the first leaves nil",
			fn:     "@main.countRunning",
			params: "ptr %context",
			other:  "@main.other",
			ir: `
@main.other = internal global %main.bpfCoreSchedExtOps { { ptr, ptr } { ptr null, ptr @main.countRunning }, { ptr, ptr } { ptr null, ptr @main.enqueue }, [8 x i8] c"other\00\00\00" }, align 8, !dbg !30

define internal void @main.enqueue(ptr %ctx, ptr %context) unnamed_addr #0 !dbg !32 {
entry:
  ret void
}

!30 = !DIGlobalVariableExpression(var: !31, expr: !DIExpression())
!31 = distinct !DIGlobalVariable(name: "main.other", linkageName: "main.other", scope: !9, file: !9, type: !2, isLocal: false, isDefinition: true)
!32 = distinct !DISubprogram(name: "main.enqueue", linkageName: "main.enqueue", scope: !9, file: !9, type: !33, unit: !100, spFlags: DISPFlagDefinition)
!33 = !DISubroutineType(types: !{null, !15})
`,
			want: []string{
				`@main.ops = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr null, [8 x i8] c"a,b}\00\00\00\00" }, section ".struct_ops.link"`,
				`@main.other = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr @enqueue, [8 x i8] c"other\00\00\00" }, section ".struct_ops.link"`,
				`define i32 @countRunning(ptr %ctx) unnamed_addr #0 section "struct_ops/countRunning" !dbg !20 {`,
				`define void @enqueue(ptr %ctx) unnamed_addr #0 section "struct_ops/enqueue" !dbg !32 {`,
				`linkageName: "main.ops", scope: !9, file: !9, type: !3,`,
				`linkageName: "main.other", scope: !9, file: !9, type: !3,`,
				// One type, whose Enqueue has the type of the function only the second variable holds.
				`!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreSchedExtOps", size: 192, align: 64, elements: !108)`,
				`!105 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !106, size: 64, align: 64, offset: 64)`,
				`!106 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64, align: 64)`,
				`!108 = !{!103, !105, !107}`,
			},
		},
		{
			name:   "variable of another type with the same fields, whose members LLVM makes the same nodes",
			fn:     "@main.countRunning",
			params: "ptr %context",
			other:  "@main.other",
			ir: `
%main.bpfCoreOtherOps = type { { ptr, ptr }, { ptr, ptr }, [8 x i8] }

@main.other = internal global %main.bpfCoreOtherOps { { ptr, ptr } zeroinitializer, { ptr, ptr } { ptr null, ptr @main.enqueue }, [8 x i8] c"other\00\00\00" }, align 8, !dbg !30

define internal void @main.enqueue(ptr %ctx, ptr %context) unnamed_addr #0 !dbg !32 {
entry:
  ret void
}

!30 = !DIGlobalVariableExpression(var: !31, expr: !DIExpression())
!31 = distinct !DIGlobalVariable(name: "main.other", linkageName: "main.other", scope: !9, file: !9, type: !34, isLocal: false, isDefinition: true)
!32 = distinct !DISubprogram(name: "main.enqueue", linkageName: "main.enqueue", scope: !9, file: !9, type: !33, unit: !100, spFlags: DISPFlagDefinition)
!33 = !DISubroutineType(types: !{null, !15})
!34 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreOtherOps", baseType: !35)
!35 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreOtherOps", size: 320, align: 64, elements: !4)
`,
			want: []string{
				`@main.ops = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr null, [8 x i8] c"a,b}\00\00\00\00" }, section ".struct_ops.link"`,
				`@main.other = internal global { ptr, ptr, [8 x i8] } { ptr null, ptr @enqueue, [8 x i8] c"other\00\00\00" }, section ".struct_ops.link"`,
				`define void @enqueue(ptr %ctx) unnamed_addr #0 section "struct_ops/enqueue" !dbg !32 {`,
				// The shared members stay as they were, for any other struct that has them.
				`!4 = !{!5, !6, !7}`,
				`!6 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !10, size: 128, align: 64, offset: 128)`,
				`!7 = !DIDerivedType(tag: DW_TAG_member, name: "Name", baseType: !14, size: 64, align: 8, offset: 256)`,
				`!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreSchedExtOps", size: 192, align: 64, elements: !109)`,
				`!105 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !107, size: 64, align: 64, offset: 64)`,
				`!107 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !106, size: 64, align: 64)`,
				`!109 = !{!103, !105, !108}`,
				`!35 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreOtherOps", size: 192, align: 64, elements: !114)`,
				`!111 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !112, size: 64, align: 64, offset: 64)`,
				`!112 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64, align: 64)`,
				`!114 = !{!110, !111, !113}`,
			},
		},
		{
			name:   "variable of another type, with members before and after a function that are not as aligned",
			fn:     "@main.countRunning",
			params: "ptr %context",
			other:  "@main.other",
			ir: `
%main.bpfCoreOtherOps = type { i8, { ptr, ptr }, i32 }

@main.other = internal global %main.bpfCoreOtherOps { i8 1, { ptr, ptr } { ptr null, ptr @main.enqueue }, i32 2 }, align 8, !dbg !30

define internal void @main.enqueue(ptr %ctx, ptr %context) unnamed_addr #0 !dbg !32 {
entry:
  ret void
}

!30 = !DIGlobalVariableExpression(var: !31, expr: !DIExpression())
!31 = distinct !DIGlobalVariable(name: "main.other", linkageName: "main.other", scope: !9, file: !9, type: !34, isLocal: false, isDefinition: true)
!32 = distinct !DISubprogram(name: "main.enqueue", linkageName: "main.enqueue", scope: !9, file: !9, type: !33, unit: !100, spFlags: DISPFlagDefinition)
!33 = !DISubroutineType(types: !{null, !15})
!34 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreOtherOps", baseType: !35)
!35 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreOtherOps", size: 256, align: 64, elements: !36)
!36 = !{!37, !38, !39}
!37 = !DIDerivedType(tag: DW_TAG_member, name: "Kind", baseType: !16, size: 8, align: 8)
!38 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !10, size: 128, align: 64, offset: 64)
!39 = !DIDerivedType(tag: DW_TAG_member, name: "Timeout", baseType: !40, size: 32, align: 32, offset: 192)
!40 = !DIBasicType(name: "uint32", size: 32, encoding: DW_ATE_unsigned)
`,
			want: []string{
				`@main.other = internal global { i8, ptr, i32 } { i8 1, ptr @enqueue, i32 2 }, section ".struct_ops.link"`,
				`name: "main.bpfCoreOtherOps", size: 192, align: 64,`,
				`!111 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !112, size: 64, align: 64, offset: 64)`,
				`name: "Timeout", baseType: !40, size: 32, align: 32, offset: 128)`,
			},
		},
		{
			name:    "function that is not in the program",
			fn:      "@main.missing",
			params:  "ptr %context",
			wantErr: "is not a function defined in the program",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := strings.NewReplacer("FUNC", tt.fn, "PARAMS", tt.params, "OTHER", cmp.Or(tt.other, "@main.ops"),
				`name: "Running", baseType: !10`, `name: "Running", baseType: `+cmp.Or(tt.running, "!10")).
				Replace(structOpsFuncsIR)
			m, err := ir.Parse(src + tt.ir)
			if err != nil {
				t.Fatal(err)
			}
			programs := make(programSet)
			err = structOpsModule(m, tt.sections, programs)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !programs["countRunning"] {
				t.Errorf("programs = %v, want countRunning", programs)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("output does not contain %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestFuncValue(t *testing.T) {
	tests := []struct {
		val  string
		want string
	}{
		{"{ ptr null, ptr @main.f }", "main.f"},
		{`{ ptr undef, ptr @"main.f$1" }`, "main.f$1"},
		{"{ ptr @ctx, ptr @main.f }", "main.f"},
		{"{ ptr null, ptr null }", ""},
		{"{ ptr null, ptr %f }", ""},
		{"{ ptr null }", ""},
		{"{ ptr null, ptr @main.f, ptr null }", ""},
		{"{ i64 0, ptr @main.f }", ""},
		{"{ ptr, ptr @main.f }", ""},
		{"zeroinitializer", ""},
		{"ptr @main.f", ""},
	}
	for _, tt := range tests {
		t.Run(tt.val, func(t *testing.T) {
			if got := funcValue(tt.val); got != tt.want {
				t.Errorf("funcValue(%q) = %q, want %q", tt.val, got, tt.want)
			}
		})
	}
}
