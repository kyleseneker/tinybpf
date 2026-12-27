package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// funcBTFIR has programs and subprograms with TinyGo's debug types, which list parameter types only, and variables,
// which name the parameters.
const funcBTFIR = `define i32 @prog(ptr %ctx) section "xdp" !dbg !10 {
entry:
  ret i32 0
}

define internal i64 @main.helper(i64 %a, i64 %b, ptr %context) section ".text" !dbg !20 {
entry:
  ret i64 %a
}

define internal void @main.noop(ptr %context) section ".text" !dbg !30 {
entry:
  ret void
}

define internal { i32, i32 } @main.pair(ptr %context) section ".text" !dbg !40 {
entry:
  ret { i32, i32 } zeroinitializer
}

define i32 @prog2(ptr %ctx) section "xdp" !dbg !50 {
entry:
  ret i32 1
}

define internal ptr @main.get(ptr %context) section ".text" !dbg !60 {
entry:
  ret ptr null
}

define i32 @nodebug(ptr %ctx) section "xdp" {
entry:
  ret i32 0
}

!1 = !DIFile(filename: "probe.go", directory: "/src")
!2 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!3 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64)
!4 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
!10 = distinct !DISubprogram(name: "main.prog", linkageName: "main.prog", scope: !1, file: !1, type: !11, spFlags: DISPFlagDefinition, retainedNodes: !13)
!11 = !DISubroutineType(types: !12)
!12 = !{!3}
!13 = !{!14}
!14 = !DILocalVariable(name: "ctx", arg: 1, scope: !10, file: !1, type: !3)
!20 = distinct !DISubprogram(name: "main.helper", linkageName: "main.helper", scope: !1, file: !1, type: !21, spFlags: DISPFlagDefinition, retainedNodes: !23)
!21 = !DISubroutineType(types: !22)
!22 = !{!4, !4}
!23 = !{!24, !25}
!24 = !DILocalVariable(name: "a", arg: 1, scope: !20, file: !1, type: !4)
!25 = !DILocalVariable(name: "b", arg: 2, scope: !20, file: !1, type: !4)
!30 = distinct !DISubprogram(name: "main.noop", linkageName: "main.noop", scope: !1, file: !1, type: !31, spFlags: DISPFlagDefinition)
!31 = !DISubroutineType(types: !32)
!32 = !{}
!40 = distinct !DISubprogram(name: "main.pair", linkageName: "main.pair", scope: !1, file: !1, type: !31, spFlags: DISPFlagDefinition)
!50 = distinct !DISubprogram(name: "main.prog2", linkageName: "main.prog2", scope: !1, file: !1, type: !11, spFlags: DISPFlagDefinition, retainedNodes: !51)
!51 = !{!52}
!52 = !DILocalVariable(name: "ctx", arg: 1, scope: !50, file: !1, type: !3)
!60 = distinct !DISubprogram(name: "main.get", linkageName: "main.get", scope: !1, file: !1, type: !31, spFlags: DISPFlagDefinition)
`

func TestFuncBTFModule(t *testing.T) {
	m, err := ir.Parse(funcBTFIR)
	if err != nil {
		t.Fatal(err)
	}
	funcBTFModule(m)
	out := ir.Serialize(m)
	tests := []struct {
		name, want string
	}{
		{"program returning the existing int32", `!10 = distinct !DISubprogram(name: "main.prog", linkageName: "main.prog", scope: !1, file: !1, type: !61,`},
		{"program's signature", `!61 = !DISubroutineType(types: !{!2, !3})`},
		{"program sharing a signature reuses the new one", `!50 = distinct !DISubprogram(name: "main.prog2", linkageName: "main.prog2", scope: !1, file: !1, type: !61,`},
		{"subprogram", `!20 = distinct !DISubprogram(name: "main.helper", linkageName: "main.helper", scope: !1, file: !1, type: !63,`},
		{"new basic type for a return type the module lacks", `!62 = !DIBasicType(name: "int64", size: 64, encoding: DW_ATE_signed)`},
		{"subprogram's signature", `!63 = !DISubroutineType(types: !{!62, !4, !4})`},
		{"void return", `!64 = !DISubroutineType(types: !{null})`},
		{"aggregate return is left alone", `!40 = distinct !DISubprogram(name: "main.pair", linkageName: "main.pair", scope: !1, file: !1, type: !31,`},
		{"pointer return", `!66 = !DISubroutineType(types: !{!65})`},
		{"untyped pointer", `!65 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64)`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(out, tt.want) {
				t.Errorf("output does not contain %q:\n%s", tt.want, out)
			}
		})
	}
}

func TestNameParams(t *testing.T) {
	const variable = `!70 = !DILocalVariable(name: "n", arg: 1, scope: !20, file: !1, type: !4)` + "\n"
	tests := []struct {
		name     string
		define   string
		retained string // the subprogram's retainedNodes field
		want     []string
	}{
		{
			name:   "wrapper TinyGo writes, by the IR's names",
			define: "define internal i64 @main.f(i64 %i, ptr %p, ptr %context) !dbg !20 {",
			want: []string{
				`retainedNodes: !{!71, !72})`,
				`!71 = !DILocalVariable(name: "i", arg: 1, scope: !20, file: !1, type: !4)`,
				`!72 = !DILocalVariable(name: "p", arg: 2, scope: !20, file: !1, type: !3)`,
			},
		},
		{
			name:     "one of two described",
			define:   "define internal i64 @main.f(i64 %n, ptr %p, ptr %context) !dbg !20 {",
			retained: ", retainedNodes: !{!70}",
			want:     []string{`retainedNodes: !{!70, !71})`, `!71 = !DILocalVariable(name: "p", arg: 2, scope: !20, file: !1, type: !3)`},
		},
		{
			name:     "no name in the IR",
			define:   "define internal i64 @main.f(i64 %n, ptr %0, ptr %context) !dbg !20 {",
			retained: ", retainedNodes: !{!70}",
			want:     []string{`!71 = !DILocalVariable(name: "arg2", arg: 2, scope: !20, file: !1, type: !3)`},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.define + "\nentry:\n  ret i64 0\n}\n" + `!1 = !DIFile(filename: "probe.go", directory: "/src")
!3 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "unsafe.Pointer", baseType: null, size: 64)
!4 = !DIBasicType(name: "uint64", size: 64, encoding: DW_ATE_unsigned)
!20 = distinct !DISubprogram(name: "main.f", scope: !1, file: !1, type: !21` + tt.retained + `)
!21 = !DISubroutineType(types: !{!4, !3})
` + variable)
			if err != nil {
				t.Fatal(err)
			}
			nameParams(m, m.Functions[0], m.Meta("!20"), []string{"!4", "!3"})
			out := ir.Serialize(m)
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("missing %q in:\n%s", w, out)
				}
			}
		})
	}
}

func TestRetTypeRef(t *testing.T) {
	tests := []struct {
		irType string
		want   string
		wantOK bool
	}{
		{"void", "null", true},
		{"", "null", true},
		{"i32", "!2", true},
		{"i8", `!DIBasicType(name: "int8", size: 8, encoding: DW_ATE_signed)`, true},
		{"i1", `!DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)`, true},
		{"ptr", "!DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64, align: 64)", true},
		{"{ i32, i32 }", "", false},
		{"float", `!DIBasicType(name: "float32", size: 32, encoding: DW_ATE_float)`, true},
		{"double", `!DIBasicType(name: "float64", size: 64, encoding: DW_ATE_float)`, true},
	}
	for _, tt := range tests {
		t.Run(tt.irType, func(t *testing.T) {
			m, err := ir.Parse(funcBTFIR)
			if err != nil {
				t.Fatal(err)
			}
			ref, ok := retTypeRef(m, tt.irType)
			if ok != tt.wantOK {
				t.Fatalf("retTypeRef(%q) ok = %v, want %v", tt.irType, ok, tt.wantOK)
			}
			if !ok || !strings.HasPrefix(tt.want, "!DI") {
				if ref != tt.want {
					t.Errorf("retTypeRef(%q) = %q, want %q", tt.irType, ref, tt.want)
				}
				return
			}
			if out := ir.Serialize(m); !strings.Contains(out, ref+" = "+tt.want) {
				t.Errorf("retTypeRef(%q) = %s, but the module has no %s = %s:\n%s", tt.irType, ref, ref, tt.want, out)
			}
		})
	}
}
