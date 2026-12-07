package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestExportUserGlobalsModule(t *testing.T) {
	tests := []struct {
		name    string
		src     string
		want    []string // substrings of the serialized module
		wantErr string
	}{
		{
			name: "variables of package main",
			src: `@main.targUID = internal global i32 -1, section ".data", align 4, !dbg !0
@main.count = internal global i64 zeroinitializer, section ".bss", align 8
@main.minimalSched = internal global [128 x i8] c"minimal", section ".struct_ops.link", align 1
@main.customArr = internal global [16 x i64] zeroinitializer, section ".data.custom", align 8
@main.cfgVal = internal global i32 7, section ".rodata.cfg", align 4
@"main$string" = internal unnamed_addr constant [3 x i8] c"hi\00", align 1
@"other/pkg.var" = internal global i32 0, align 4

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @main.targUID, align 4
  %h = call i32 @main.targUIDHelper(ptr undef)
  ret i32 %v
}

define internal i32 @main.targUIDHelper(ptr %context) section ".text" {
entry:
  ret i32 0
}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "main.targUID", linkageName: "main.targUID", scope: !2, file: !2, isLocal: false, isDefinition: true)
!2 = !DIFile(filename: "x.go", directory: "/")
`,
			want: []string{
				`@targUID = global i32 -1, section ".data"`,
				`@count = global i64 zeroinitializer, section ".bss"`,
				`@minimalSched = global [128 x i8] c"minimal", section ".struct_ops.link"`,
				`@customArr = global [16 x i64] zeroinitializer, section ".data.custom"`,
				`@cfgVal = global i32 7, section ".rodata.cfg"`,
				`load i32, ptr @targUID`,
				`call i32 @main.targUIDHelper(ptr undef)`,
				`name: "targUID", linkageName: "targUID"`,
				`@"main$string" = internal unnamed_addr constant`,
				`@"other/pkg.var" = internal global`,
			},
		},
		{
			name: "variable whose name needs quotes",
			src: `@"main.caf\C3\A9" = internal global i32 1, section ".data", align 4

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @"main.caf\C3\A9", align 4
  ret i32 %v
}
`,
			want: []string{`@"caf\C3\A9" = global i32 1, section ".data"`, `load i32, ptr @"caf\C3\A9"`},
		},
		{
			name: "variable with a program's name",
			src: `@main.prog = internal global i32 1, section ".data", align 4

define i32 @prog(ptr %ctx) {
entry:
  %v = load i32, ptr @main.prog, align 4
  ret i32 %v
}
`,
			wantErr: "variable main.prog and prog would both be named prog in the object",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(tt.src)
			if err != nil {
				t.Fatal(err)
			}
			err = exportUserGlobalsModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("exportUserGlobalsModule() error = %v, want one containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			out := ir.Serialize(m)
			for _, want := range tt.want {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q in:\n%s", want, out)
				}
			}
		})
	}
}
