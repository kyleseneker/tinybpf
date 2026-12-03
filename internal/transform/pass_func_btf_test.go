package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// funcBTFIR has programs and subprograms with TinyGo's debug types, which list parameter types only.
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
!10 = distinct !DISubprogram(name: "main.prog", linkageName: "main.prog", scope: !1, file: !1, type: !11, spFlags: DISPFlagDefinition)
!11 = !DISubroutineType(types: !12)
!12 = !{!3}
!20 = distinct !DISubprogram(name: "main.helper", linkageName: "main.helper", scope: !1, file: !1, type: !21, spFlags: DISPFlagDefinition)
!21 = !DISubroutineType(types: !22)
!22 = !{!4, !4}
!30 = distinct !DISubprogram(name: "main.noop", linkageName: "main.noop", scope: !1, file: !1, type: !31, spFlags: DISPFlagDefinition)
!31 = !DISubroutineType(types: !32)
!32 = !{}
!40 = distinct !DISubprogram(name: "main.pair", linkageName: "main.pair", scope: !1, file: !1, type: !31, spFlags: DISPFlagDefinition)
!50 = distinct !DISubprogram(name: "main.prog2", linkageName: "main.prog2", scope: !1, file: !1, type: !11, spFlags: DISPFlagDefinition)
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
		{"program named after its symbol, returning the existing int32", `!10 = distinct !DISubprogram(name: "prog", linkageName: "prog", scope: !1, file: !1, type: !61,`},
		{"program's signature", `!61 = !DISubroutineType(types: !{!2, !3})`},
		{"program sharing a signature reuses the new one", `!50 = distinct !DISubprogram(name: "prog2", linkageName: "prog2", scope: !1, file: !1, type: !61,`},
		{"subprogram keeps its name", `!20 = distinct !DISubprogram(name: "main.helper", linkageName: "main.helper", scope: !1, file: !1, type: !63,`},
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

func TestDIBuilderTypeRef(t *testing.T) {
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
		{"double", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.irType, func(t *testing.T) {
			m, err := ir.Parse(funcBTFIR)
			if err != nil {
				t.Fatal(err)
			}
			b := newDIBuilder(m)
			ref, ok := b.typeRef(tt.irType)
			if ok != tt.wantOK {
				t.Fatalf("typeRef(%q) ok = %v, want %v", tt.irType, ok, tt.wantOK)
			}
			if !ok || !strings.HasPrefix(tt.want, "!DI") {
				if ref != tt.want {
					t.Errorf("typeRef(%q) = %q, want %q", tt.irType, ref, tt.want)
				}
				return
			}
			if out := ir.Serialize(m); !strings.Contains(out, ref+" = "+tt.want) {
				t.Errorf("typeRef(%q) = %s, but the module has no %s = %s:\n%s", tt.irType, ref, ref, tt.want, out)
			}
		})
	}
}

func TestTupleEntries(t *testing.T) {
	byID := map[int]*ir.MetadataNode{
		1: {ID: 1, Tuple: []string{"!4", "!4", "null"}},
		2: {ID: 2},
		3: {ID: 3, Kind: "DIBasicType"},
	}
	tests := []struct {
		name   string
		ref    string
		want   []string
		wantOK bool
	}{
		{"reference keeps duplicates and nulls", "!1", []string{"!4", "!4", "null"}, true},
		{"empty tuple", "!2", nil, true},
		{"inline", "!{!4, null}", []string{"!4", "null"}, true},
		{"empty inline", "!{}", nil, true},
		{"not a tuple", "!3", nil, false},
		{"missing node", "!9", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tupleEntries(tt.ref, byID)
			if ok != tt.wantOK || strings.Join(got, "|") != strings.Join(tt.want, "|") {
				t.Errorf("tupleEntries(%q) = %q, %v, want %q, %v", tt.ref, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
