package transform

import (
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
!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreSchedExtOps", size: 1024, elements: !{})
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
		wantErr     string
	}{
		{
			name:        "typedef of a struct",
			arg:         "ptr @main.minimalSched",
			typ:         "!2",
			wantSection: structOpsSection,
			wantVarType: "!3",
		},
		{
			name:        "struct",
			arg:         "ptr @main.minimalSched",
			typ:         "!3",
			wantSection: structOpsSection,
			wantVarType: "!3",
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
			err = structOpsModule(m)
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
			out := ir.Serialize(m)
			if strings.Contains(out, "call void @\"github.com/kyleseneker/tinybpf/bpf.StructOps\"") {
				t.Errorf("the bpf.StructOps call remains:\n%s", out)
			}
			if !strings.Contains(out, "type: "+tt.wantVarType+",") {
				t.Errorf("variable type is not %s:\n%s", tt.wantVarType, out)
			}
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

// structOpsFuncsIR is TinyGo's output for a sched_ext_ops variable with function members, one set and one nil.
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
!20 = distinct !DISubprogram(name: "main.countRunning", linkageName: "main.countRunning", scope: !9, file: !9, type: !21, spFlags: DISPFlagDefinition)
!21 = !DISubroutineType(types: !{})
`

func TestStructOpsModuleFunctions(t *testing.T) {
	tests := []struct {
		name    string
		fn      string
		params  string
		want    []string
		wantErr string
	}{
		{
			name:   "function member",
			fn:     "@main.countRunning",
			params: "ptr %context",
			want: []string{
				`@main.ops = internal global { ptr, ptr, [8 x i8] } { ptr @countRunning, ptr null, [8 x i8] c"a,b}\00\00\00\00" }, section ".struct_ops.link"`,
				`define i32 @countRunning(ptr %ctx) unnamed_addr #0 section "struct_ops/countRunning" !dbg !20 {`,
				`call void @main.helper(ptr undef)`,
				`name: "countRunning", linkageName: "countRunning"`,
				// The members laid out with one pointer each: name moves from bit 256 to 128, the struct to 192 bits.
				`!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreSchedExtOps", size: 192,`,
				`!6 = !DIDerivedType(tag: DW_TAG_member, name: "Enqueue", baseType: !24, size: 64, align: 64, offset: 64)`,
				`!7 = !DIDerivedType(tag: DW_TAG_member, name: "Name", baseType: !14, size: 64, align: 8, offset: 128)`,
				`!22 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !21, size: 64, align: 64)`,
				`!23 = !DISubroutineType(types: !{null})`,
				`!24 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !23, size: 64, align: 64)`,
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
			name:    "function with more than its context",
			fn:      "@main.countRunning",
			params:  "i64 %x, ptr %context",
			wantErr: "takes 2 arguments",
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
			src := strings.NewReplacer("FUNC", tt.fn, "PARAMS", tt.params).Replace(structOpsFuncsIR)
			m, err := ir.Parse(src)
			if err != nil {
				t.Fatal(err)
			}
			err = structOpsModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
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

func TestIsContextParam(t *testing.T) {
	tests := []struct {
		param string
		want  bool
	}{
		{"ptr %context", true},
		{"ptr readnone captures(none) %context", true},
		{"ptr %ctx", false},
		{"i64 %context", false},
		{"%context", false},
		{"ptr %context2", false},
	}
	for _, tt := range tests {
		t.Run(tt.param, func(t *testing.T) {
			if got := isContextParam(tt.param); got != tt.want {
				t.Errorf("isContextParam(%q) = %v, want %v", tt.param, got, tt.want)
			}
		})
	}
}

func TestSplitAggregate(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{"scalars", "i32 1, i64 2", []string{"i32 1", "i64 2"}},
		{"nested struct", "{ ptr, ptr } { ptr null, ptr @f }, i8 0", []string{"{ ptr, ptr } { ptr null, ptr @f }", "i8 0"}},
		{"string with separators", `[4 x i8] c"a,}\00", i32 3`, []string{`[4 x i8] c"a,}\00"`, "i32 3"}},
		{"array", "[2 x i32] [i32 1, i32 2]", []string{"[2 x i32] [i32 1, i32 2]"}},
		{"empty", "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := splitAggregate(tt.body)
			if strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("splitAggregate(%q) = %q, want %q", tt.body, got, tt.want)
			}
		})
	}
}

func TestSplitTypedValue(t *testing.T) {
	tests := []struct {
		elem, wantType, wantValue string
	}{
		{"i32 1", "i32", "1"},
		{"{ ptr, ptr } { ptr null, ptr @f }", "{ ptr, ptr }", "{ ptr null, ptr @f }"},
		{"[2 x i8] c\"ab\"", "[2 x i8]", "c\"ab\""},
		{"ptr", "ptr", ""},
	}
	for _, tt := range tests {
		t.Run(tt.elem, func(t *testing.T) {
			typ, val := splitTypedValue(tt.elem)
			if typ != tt.wantType || val != tt.wantValue {
				t.Errorf("splitTypedValue(%q) = %q, %q, want %q, %q", tt.elem, typ, val, tt.wantType, tt.wantValue)
			}
		})
	}
}
