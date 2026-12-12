package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCoreTypeMeta(t *testing.T) {
	m, err := ir.Parse(coreTypedefIR)
	if err != nil {
		t.Fatal(err)
	}
	meta := coreTypeMeta(m)
	if got := meta["%main.bpfCoreTaskStruct"]; got == nil || got.ID != 2 {
		t.Fatalf("struct DI for bpfCoreTaskStruct = %v, want !2 (the typedef's base)", got)
	}
	if !strings.Contains(ir.Serialize(m), `!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !3, name: "main.bpfCoreTaskStruct")`) {
		t.Errorf("anonymous struct not named from its typedef:\n%s", ir.Serialize(m))
	}
}

const coreTypedefIR = `%main.bpfCoreTaskStruct = type { i32, i32, ptr }
!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !2)
!2 = !DICompositeType(tag: DW_TAG_structure_type, size: 128, align: 64, elements: !3)
!3 = !{!4, !5, !6}
!4 = !DIDerivedType(tag: DW_TAG_member, name: "Pid", baseType: !9, size: 32, align: 32)
!5 = !DIDerivedType(tag: DW_TAG_member, name: "Tgid", baseType: !9, size: 32, align: 32, offset: 32)
!6 = !DIDerivedType(tag: DW_TAG_member, name: "RealParent", baseType: !9, size: 64, align: 64, offset: 64)
!7 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.otherStruct", elements: !8)
!8 = !{}
!9 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
`

func TestCoreTypeArg(t *testing.T) {
	tests := []struct {
		fn                string
		wantType, wantArg string
		wantOK            bool
	}{
		{"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.bpfCoreTaskStruct]", "main.bpfCoreTaskStruct",
			"named:main.bpfCoreTaskStruct", true},
		{"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.event]", "main.event", "named:main.event", false},
		{"github.com/kyleseneker/tinybpf/bpf.CoreEnumValue[basic:int32]", "basic:int32", "basic:int32", false},
		{"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.fn, func(t *testing.T) {
			if typeName, arg, ok := coreTypeArg(tt.fn); typeName != tt.wantType || arg != tt.wantArg || ok != tt.wantOK {
				t.Errorf("coreTypeArg = %q, %q, %v, want %q, %q, %v", typeName, arg, ok, tt.wantType, tt.wantArg, tt.wantOK)
			}
		})
	}
}
