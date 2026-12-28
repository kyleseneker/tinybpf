package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// coreTypeInfoIR is a program calling an instance of bpf.CoreTypeExists, as TinyGo emits it, with the instance's
// type argument and the marker call's argument filled in by each test.
const coreTypeInfoIR = `define i32 @prog(ptr %ctx) {
entry:
  %0 = call i32 @"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[TYPEARG]"(ptr undef)
  ret i32 %0
}

define internal i32 @"github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[TYPEARG]"(ptr %context) !dbg !10 {
entry:
  %0 = call i32 @"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo"(ARG, ptr undef), !dbg !15
  ret i32 %0
}

declare i32 @"github.com/kyleseneker/tinybpf/bpf.coreTypeInfo"(i64, ptr)

!10 = distinct !DISubprogram(name: "CoreTypeExists", spFlags: DISPFlagDefinition)
!13 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.bpfCoreTaskStruct", baseType: !14)
!14 = !DICompositeType(tag: DW_TAG_structure_type, size: 32, elements: !16)
!15 = !DILocation(line: 1, scope: !10)
!16 = !{}
`

func TestRewriteCoreTypeInfoModule(t *testing.T) {
	tests := []struct {
		name    string
		typeArg string
		arg     string
		want    []string
		wantErr string
	}{
		{
			name:    "type exists",
			typeArg: "named:main.bpfCoreTaskStruct",
			arg:     "i64 0",
			want: []string{
				`%0 = call i32 @llvm.bpf.preserve.type.info(i32 0, i64 0), !dbg !15, !llvm.preserve.access.index !17`,
				typeInfoIntrinsicDecl,
			},
		},
		{
			name:    "type size",
			typeArg: "named:main.bpfCoreTaskStruct",
			arg:     "i64 1",
			want:    []string{`%0 = call i32 @llvm.bpf.preserve.type.info(i32 0, i64 1), !dbg !15, !llvm.preserve.access.index !17`},
		},
		{
			name:    "after one that core-access adds",
			typeArg: "named:main.bpfCoreTaskStruct",
			arg:     "i64 1, ptr undef), !dbg !15\n  %1 = call i32 @llvm.bpf.preserve.type.info(i32 0, i64 1",
			want:    []string{`%0 = call i32 @llvm.bpf.preserve.type.info(i32 1, i64 1), !dbg !15, !llvm.preserve.access.index !17`},
		},
		{
			name:    "not a bpfCore struct",
			typeArg: "named:main.event",
			arg:     "i64 0",
			wantErr: "named:main.event is not a bpfCore struct",
		},
		{
			name:    "not a named type",
			typeArg: "pointer:named:main.bpfCoreTaskStruct",
			arg:     "i64 0",
			wantErr: "pointer:named:main.bpfCoreTaskStruct is not a bpfCore struct",
		},
		{
			name:    "bpfCore struct without a debug type",
			typeArg: "named:main.bpfCoreCred",
			arg:     "i64 0",
			wantErr: "main.bpfCoreCred has no debug type; use the type elsewhere in the program",
		},
		{
			name:    "flag that is not a constant",
			typeArg: "named:main.bpfCoreTaskStruct",
			arg:     "i64 %f",
			wantErr: "passes a flag that is not a constant",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(strings.NewReplacer("TYPEARG", tt.typeArg, "ARG", tt.arg).Replace(coreTypeInfoIR))
			if err != nil {
				t.Fatal(err)
			}
			err = rewriteCoreTypeInfoModule(m)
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
			for _, w := range tt.want {
				if !strings.Contains(out, w) {
					t.Errorf("output does not contain %q:\n%s", w, out)
				}
			}
		})
	}
}

func TestCoreTypeInfoTarget(t *testing.T) {
	m, err := ir.Parse(strings.NewReplacer("TYPEARG", "named:main.bpfCoreTaskStruct", "ARG", "i64 0").Replace(coreTypeInfoIR))
	if err != nil {
		t.Fatal(err)
	}
	typeMeta := coreTypeMeta(m)
	tests := []struct {
		name, fn, wantErr string
		wantID            int
	}{
		{"instance", "github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.bpfCoreTaskStruct]", "", 17},
		{"not an instance", "github.com/kyleseneker/tinybpf/bpf.CoreTypeExists", "is not an instance of a generic function", 0},
		{"unterminated type argument", "github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.bpfCoreTaskStruct", "is not an instance", 0},
		{"a basic type", "github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[basic:uint32]", "is not a bpfCore struct", 0},
		{"a name that only contains bpfCore", "github.com/kyleseneker/tinybpf/bpf.CoreTypeExists[named:main.mybpfCoreTask]",
			"is not a bpfCore struct", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comp, err := coreTypeInfoTarget(&ir.Function{Name: tt.fn}, typeMeta)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || comp.ID != tt.wantID {
				t.Fatalf("coreTypeInfoTarget() = %v, %v, want node !%d", comp, err, tt.wantID)
			}
		})
	}
}
