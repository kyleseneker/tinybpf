package transform

import (
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCorePassModule(t *testing.T) {
	tests := []struct {
		name    string
		module  *ir.Module
		wantErr bool
	}{
		{
			name:    "empty module succeeds",
			module:  &ir.Module{},
			wantErr: false,
		},
		{
			name: "unparsed bpfCore GEP propagates error",
			module: func() *ir.Module {
				fn := &ir.Function{
					Name: "f",
					BodyRaw: []string{
						"entry:",
						"  %0 = getelementptr %main.bpfCoreTaskStruct, ptr %p, i32 0",
					},
				}
				return &ir.Module{
					TypeDefs:  []*ir.TypeDef{{Name: "%main.bpfCoreTaskStruct", Fields: []string{"i32", "i64"}}},
					Functions: []*ir.Function{fn},
					Entries:   []ir.TopLevelEntry{{Kind: ir.TopFunction, Function: fn, Raw: "define i32 @f() {"}},
				}
			}(),
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := corePassModule(tt.module)
			if (err != nil) != tt.wantErr {
				t.Fatalf("corePassModule() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestAddIntrinsicDeclToModule(t *testing.T) {
	const name = "llvm.bpf.preserve.field.info"
	tests := []struct {
		name    string
		entries []ir.TopLevelEntry
		want    []string // each entry's kind, with the declared name for a declaration
	}{
		{
			name:    "declaration before the first function",
			entries: []ir.TopLevelEntry{{Kind: ir.TopGlobal}, {Kind: ir.TopFunction}},
			want:    []string{"global", "declare " + name, "function"},
		},
		{
			name:    "declaration at the end of a module without functions",
			entries: []ir.TopLevelEntry{{Kind: ir.TopGlobal}},
			want:    []string{"global", "declare " + name},
		},
		{
			name:    "declared already",
			entries: []ir.TopLevelEntry{{Kind: ir.TopDeclare, Raw: fieldInfoIntrinsicDecl, Declare: &ir.Declare{Name: name}}},
			want:    []string{"declare " + name},
		},
		{
			name: "declaration that was removed",
			entries: []ir.TopLevelEntry{
				{Kind: ir.TopDeclare, Raw: fieldInfoIntrinsicDecl, Declare: &ir.Declare{Name: name}, Removed: true},
				{Kind: ir.TopFunction},
			},
			want: []string{"removed", "declare " + name, "function"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &ir.Module{Entries: tt.entries}
			addIntrinsicDeclToModule(m, name, fieldInfoIntrinsicDecl)
			var got []string
			for _, e := range m.Entries {
				switch {
				case e.Removed:
					got = append(got, "removed")
				case e.Kind == ir.TopDeclare:
					got = append(got, "declare "+e.Declare.Name)
				case e.Kind == ir.TopFunction:
					got = append(got, "function")
				case e.Kind == ir.TopGlobal:
					got = append(got, "global")
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("entries = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFindCoreTypeMetaFromAST(t *testing.T) {
	m, err := ir.Parse(coreTypedefIR)
	if err != nil {
		t.Fatal(err)
	}
	meta := findCoreTypeMetaFromAST(m)
	if got := meta["%main.bpfCoreTaskStruct"]; got != 2 {
		t.Fatalf("struct DI for bpfCoreTaskStruct = !%d, want !2 (the typedef's base)", got)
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
