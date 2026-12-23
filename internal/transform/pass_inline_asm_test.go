package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestInlineAsmModule(t *testing.T) {
	const (
		canLoop    = `call i1 @"github.com/kyleseneker/tinybpf/bpf.CanLoop"(ptr undef)`
		barrierVar = `@"github.com/kyleseneker/tinybpf/bpf.BarrierVar[T]"`
	)
	tests := []struct {
		name    string
		body    string
		want    string // the body the stage leaves
		wantErr string
	}{
		{
			name: "each CanLoop",
			body: "  %0 = " + canLoop + ", !dbg !5\n  %1 = " + canLoop + "\n",
			want: `  %can_loop.1 = call i64 asm sideeffect "$0 = 0\0Amay_goto +1\0A$0 = 1", "=r"() nounwind, !dbg !5
  %0 = icmp ne i64 %can_loop.1, 0, !dbg !5
  %can_loop.2 = call i64 asm sideeffect "$0 = 0\0Amay_goto +1\0A$0 = 1", "=r"() nounwind
  %1 = icmp ne i64 %can_loop.2, 0
`,
		},
		{
			name: "BarrierVar of 64 bits and of a pointer",
			body: "  %0 = call i64 " + barrierVar + "(i64 %n, ptr undef), !dbg !5\n" +
				"  %1 = call ptr " + barrierVar + "(ptr nonnull %ctx, ptr undef)\n",
			want: `  %0 = call i64 asm sideeffect "", "=r,0"(i64 %n) nounwind, !dbg !5
  %1 = call ptr asm sideeffect "", "=r,0"(ptr %ctx) nounwind
`,
		},
		{
			name: "BarrierVar of a narrower integer",
			body: "  %0 = trunc i64 %n to i16\n  %1 = call i16 " + barrierVar + "(i16 %0, ptr undef), !dbg !5\n",
			want: `  %0 = trunc i64 %n to i16
  %barrier_var.1.in = zext i16 %0 to i64, !dbg !5
  %barrier_var.1.out = call i64 asm sideeffect "", "=r,0"(i64 %barrier_var.1.in) nounwind, !dbg !5
  %1 = trunc nuw i64 %barrier_var.1.out to i16, !dbg !5
`,
		},
		{
			name:    "BarrierVar of a bool",
			body:    "  %0 = call i1 " + barrierVar + "(i1 true, ptr undef)\n",
			wantErr: "bpf.BarrierVar needs an integer or a pointer",
		},
		{
			name:    "BarrierVar of a string",
			body:    "  %0 = call { ptr, i64 } " + barrierVar + "(ptr %ctx, i64 1, ptr undef)\n",
			wantErr: "bpf.BarrierVar needs an integer or a pointer",
		},
		{
			name:    "CanLoop as a value",
			body:    "  call void @main.while(ptr null, ptr @\"github.com/kyleseneker/tinybpf/bpf.CanLoop\", ptr undef)\n",
			wantErr: "bpf.CanLoop is used other than by a call; call it",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			parse := func(body string) *ir.Module {
				m, err := ir.Parse("define i32 @prog(ptr %ctx, i64 %n) {\nentry:\n" + body + "  ret i32 0\n}\n")
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			m := parse(tt.body)
			err := inlineAsmModule(m)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error = %v, want one with %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got, want := ir.Serialize(m), ir.Serialize(parse(tt.want)); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
