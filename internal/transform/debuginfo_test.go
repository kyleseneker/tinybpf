package transform

import (
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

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
