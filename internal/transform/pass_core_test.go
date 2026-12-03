package transform

import (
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
	t.Run("adds new decl", func(t *testing.T) {
		m := &ir.Module{
			Entries: []ir.TopLevelEntry{
				{Kind: ir.TopFunction},
			},
		}
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.field.info", fieldInfoIntrinsicDecl)
		if len(m.Declares) != 1 {
			t.Fatalf("expected 1 declare, got %d", len(m.Declares))
		}
		if m.Declares[0].Name != "llvm.bpf.preserve.field.info" {
			t.Errorf("name = %q", m.Declares[0].Name)
		}
	})

	t.Run("skips when already exists in declares", func(t *testing.T) {
		existing := &ir.Declare{Name: "llvm.bpf.preserve.field.info"}
		m := &ir.Module{Declares: []*ir.Declare{existing}}
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.field.info", fieldInfoIntrinsicDecl)
		if len(m.Declares) != 1 {
			t.Errorf("expected 1 declare (no dup), got %d", len(m.Declares))
		}
	})

	t.Run("skips when already exists in entries", func(t *testing.T) {
		m := &ir.Module{
			Entries: []ir.TopLevelEntry{
				{Kind: ir.TopDeclare, Raw: fieldInfoIntrinsicDecl},
			},
		}
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.field.info", fieldInfoIntrinsicDecl)
		if len(m.Declares) != 0 {
			t.Errorf("expected 0 new declares, got %d", len(m.Declares))
		}
	})

	t.Run("appends when no func entry", func(t *testing.T) {
		m := &ir.Module{
			Entries: []ir.TopLevelEntry{
				{Kind: ir.TopGlobal},
			},
		}
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.field.info", fieldInfoIntrinsicDecl)
		if len(m.Entries) != 2 {
			t.Fatalf("expected 2 entries, got %d", len(m.Entries))
		}
		if m.Entries[1].Kind != ir.TopDeclare {
			t.Error("expected last entry to be declare")
		}
	})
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
