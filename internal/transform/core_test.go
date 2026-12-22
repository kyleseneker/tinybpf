package transform

import (
	"maps"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCoreTypeMeta(t *testing.T) {
	// The typedefs of FIRST and SECOND, structs with the same fields, name one node, as LLVM makes of the two.
	const sharedIR = `!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "FIRST", baseType: !3)
!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "SECOND", baseType: !3)
!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !{})
`
	tests := []struct {
		name    string
		src     string
		want    map[string]string // each type's struct
		wantOut []string
	}{
		{
			name: "a typedef's struct",
			src:  coreTypedefIR,
			want: map[string]string{"%main.bpfCoreTaskStruct": `!10 = !DICompositeType(tag: DW_TAG_structure_type, ` +
				`size: 128, align: 64, elements: !3, name: "main.bpfCoreTaskStruct")`},
			wantOut: []string{`!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !10)`},
		},
		{
			name: "a struct with a name of its own",
			src:  `!1 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreRq", elements: !{})`,
			want: map[string]string{
				"%main.bpfCoreRq": `!1 = !DICompositeType(tag: DW_TAG_structure_type, name: "main.bpfCoreRq", elements: !{})`,
			},
		},
		{
			name: "two bpfCore structs with the same fields",
			src:  strings.NewReplacer("FIRST", "main.bpfCoreRq", "SECOND", "main.bpfCoreOther").Replace(sharedIR),
			want: map[string]string{
				"%main.bpfCoreRq":    `!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !{}, name: "main.bpfCoreRq")`,
				"%main.bpfCoreOther": `!5 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !{}, name: "main.bpfCoreOther")`,
			},
			wantOut: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreRq", baseType: !4)`,
				`!2 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreOther", baseType: !5)`,
			},
		},
		{
			name: "a bpfCore struct with the same fields as another struct",
			src:  strings.NewReplacer("FIRST", "main.event", "SECOND", "main.bpfCoreRq").Replace(sharedIR),
			want: map[string]string{
				"%main.bpfCoreRq": `!4 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !{}, name: "main.bpfCoreRq")`,
			},
			wantOut: []string{
				`!1 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.event", baseType: !3)`,
				"!3 = !DICompositeType(tag: DW_TAG_structure_type, size: 64, elements: !{})\n",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			meta := coreTypeMeta(m)
			out := ir.Serialize(m)
			if len(meta) != len(tt.want) {
				t.Errorf("%d types, want %d", len(meta), len(tt.want))
			}
			for name, want := range tt.want {
				if comp := meta[name]; comp == nil || !strings.HasPrefix(want, comp.Ref()+" = ") {
					t.Errorf("struct of %s = %v, want %s", name, comp, want)
				}
				requireText(t, out, []string{want}, nil)
			}
			requireText(t, out, tt.wantOut, nil)
			if again := coreTypeMeta(m); !maps.Equal(again, meta) {
				t.Errorf("a second call's types = %v, want the first's, %v", again, meta)
			}
		})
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
