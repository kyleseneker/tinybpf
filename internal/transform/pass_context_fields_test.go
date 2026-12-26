package transform

import (
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestContextFieldsModule(t *testing.T) {
	const skBuff = `%"github.com/kyleseneker/tinybpf/bpf.SkBuff"`
	const mark0 = "%tinybpf.context.0 = call ptr @llvm.preserve.static.offset(ptr "
	const mark1 = "%tinybpf.context.1 = call ptr @llvm.preserve.static.offset(ptr "
	tests := []struct {
		name   string
		body   []string // the instructions of the program, @prog(ptr %ctx), whose context is a main.args
		want   []string // what they become, or nil if they stay as they are
		helper []string // what the body of main.helper(ptr %p) becomes, or nil if it stays as it is
	}{
		{
			name: "a field of the context",
			body: []string{"%f = getelementptr inbounds %main.args, ptr %ctx, i32 0, i32 1, !dbg !9"},
			want: []string{mark0 + "%ctx), !dbg !9",
				"%f = getelementptr inbounds %main.args, ptr %tinybpf.context.0, i32 0, i32 1, !dbg !9"},
		},
		{
			name: "bytes of the context",
			body: []string{"%f = getelementptr i8, ptr %ctx, i64 8"},
			want: []string{mark0 + "%ctx)", "%f = getelementptr i8, ptr %tinybpf.context.0, i64 8"},
		},
		{
			name: "an element of an array in the context",
			body: []string{"%f = getelementptr %main.args, ptr %ctx, i32 0, i32 1",
				"%e = getelementptr [6 x i64], ptr %f, i32 0, i64 %n"},
			want: []string{mark0 + "%ctx)", "%f = getelementptr %main.args, ptr %tinybpf.context.0, i32 0, i32 1",
				"%e = getelementptr [6 x i64], ptr %f, i32 0, i64 %n"},
		},
		{
			name:   "a field that a function takes of the context",
			body:   []string{"%v = call i64 @main.helper(ptr %ctx)"},
			helper: []string{mark0 + "%p)", "%f = getelementptr i8, ptr %tinybpf.context.0, i64 16"},
		},
		{
			name: "a field of a context that a closure captured",
			body: []string{"%p = load ptr, ptr %q, align 8", "%f = getelementptr %main.args, ptr %p, i32 0, i32 1"},
			want: []string{"%p = load ptr, ptr %q, align 8", mark0 + "%p)",
				"%f = getelementptr %main.args, ptr %tinybpf.context.0, i32 0, i32 1"},
		},
		{
			name: "fields of the bpf package's structs",
			body: []string{"%f = getelementptr " + skBuff + ", ptr %p, i32 0, i32 1",
				"%g = getelementptr " + skBuff + ", ptr %q, i32 0, i32 2"},
			want: []string{mark0 + "%p)", "%f = getelementptr " + skBuff + ", ptr %tinybpf.context.0, i32 0, i32 1",
				mark1 + "%q)", "%g = getelementptr " + skBuff + ", ptr %tinybpf.context.1, i32 0, i32 2"},
		},
		{
			name: "a field of a struct on the stack",
			body: []string{"%s = alloca %main.args, align 8", "%f = getelementptr %main.args, ptr %s, i32 0, i32 1"},
		},
		{
			name: "a field of another struct",
			body: []string{"%f = getelementptr %main.event, ptr %p, i32 0, i32 1"},
		},
		{
			name: "the context's first field",
			body: []string{"%v = load i64, ptr %ctx, align 8"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse(`%main.args = type { i64, [6 x i64] }
%main.event = type { i64, i64 }
` + skBuff + ` = type { i32, i32, i32 }

define i32 @prog(ptr %ctx) section "tracepoint/raw_syscalls/sys_enter" !dbg !1 {
entry:
  ` + strings.Join(tt.body, "\n  ") + `
}

define internal i64 @main.helper(ptr %p) section ".text" {
entry:
  %f = getelementptr i8, ptr %p, i64 16
}

!1 = distinct !DISubprogram(name: "main.prog", type: !2)
!2 = !DISubroutineType(types: !{!3, !4})
!3 = !DIBasicType(name: "int32", size: 32, encoding: DW_ATE_signed)
!4 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!5 = !DIDerivedType(tag: DW_TAG_typedef, name: "main.args", baseType: !6)
!6 = !DICompositeType(tag: DW_TAG_structure_type, size: 448, elements: !{})
!9 = !DILocation(line: 2, column: 1, scope: !1)
`)
			if err != nil {
				t.Fatal(err)
			}
			contextFieldsModule(m)
			wants := [][]string{tt.want, tt.helper}
			if tt.want == nil {
				wants[0] = tt.body
			}
			if tt.helper == nil {
				wants[1] = []string{"%f = getelementptr i8, ptr %p, i64 16"}
			}
			for i, want := range wants {
				var got []string
				for _, inst := range m.Functions[i].Blocks[0].Instructions {
					got = append(got, inst.String())
				}
				if !slices.Equal(got, want) {
					t.Errorf("%s becomes\n%s\nwant\n%s", m.Functions[i].Name, strings.Join(got, "\n"), strings.Join(want, "\n"))
				}
			}
			marks := tt.want != nil || tt.helper != nil
			if got := strings.Contains(ir.Serialize(m), "declare ptr @llvm.preserve.static.offset(ptr)\n"); got != marks {
				t.Errorf("the mark is declared: %t, want %t", got, marks)
			}
		})
	}
}
