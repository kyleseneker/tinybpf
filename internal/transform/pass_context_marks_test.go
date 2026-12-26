package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestContextMarksModule(t *testing.T) {
	tests := []struct {
		name string
		body string // the instructions of a function of %ctx and %n
		want string
	}{
		{
			name: "an access whose offset is a variable",
			body: "  %c = call ptr @llvm.preserve.static.offset(ptr %ctx), !dbg !7\n" +
				"    #dbg_value(ptr %c, !8, !DIExpression(), !7)\n" +
				"  %e = getelementptr i32, ptr %c, i64 %n\n  %v = load i32, ptr %e, align 4\n  ret i32 %v",
			want: "    #dbg_value(ptr %ctx, !8, !DIExpression(), !7)\n" +
				"  %e = getelementptr i32, ptr %ctx, i64 %n\n  %v = load i32, ptr %e, align 4\n  ret i32 %v",
		},
		{
			name: "a mark of a mark, used in another block",
			body: "  %a = call ptr @llvm.preserve.static.offset(ptr %ctx)\n  %b = tail call ptr @llvm.preserve.static.offset(ptr %a)\n" +
				"  br label %next\n\nnext:\n  %e = getelementptr i32, ptr %b, i64 %n\n  ret ptr %e",
			want: "  br label %next\n\nnext:\n  %e = getelementptr i32, ptr %ctx, i64 %n\n  ret ptr %e",
		},
		{
			name: "no mark",
			body: "  %v = call ptr @main.f(ptr %ctx)\n  ret ptr %v",
			want: "  %v = call ptr @main.f(ptr %ctx)\n  ret ptr %v",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parse := func(body string) *ir.Module {
				m, err := ir.Parse("define ptr @f(ptr %ctx, i64 %n) {\nentry:\n" + body + "\n}\n")
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			m := parse(tt.body)
			contextMarksModule(m)
			if got, want := ir.Serialize(m), ir.Serialize(parse(tt.want)); got != want {
				t.Errorf("contextMarksModule() gives\n%s\nwant\n%s", got, want)
			}
		})
	}
}
