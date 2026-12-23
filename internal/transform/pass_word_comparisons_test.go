package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestWordComparisonsModule(t *testing.T) {
	const (
		lookup  = "  %v = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %p)\n"
		loads   = "  %x = load i32, ptr %p, align 2\n  %y = load i32, ptr %q, align 1\n"
		differs = "  %c = icmp ne i32 %x, %y\n"
		branch  = "  br i1 %c, label %a, label %b\n"
		// ends are the blocks that branch goes to, the first with a phi.
		ends = "a:\n  %r = phi i32 [ 1, %entry ]\n  ret i32 %r\nb:\n  ret i32 2\n"
	)
	tests := []struct {
		name string
		body string // the blocks of prog
		want string // what the stage makes of them, or "" if it leaves them
	}{
		{
			name: "loads from a map's value, which are aligned",
			body: lookup + "  %v8 = getelementptr i8, ptr %v, i64 8\n  %x = load i64, ptr %v8, align 1\n" +
				"  %c = icmp eq i64 %x, 5\n" + branch + ends,
			want: lookup + "  %v8 = getelementptr i8, ptr %v, i64 8\n  %x = load i64, ptr %v8, align 8\n" +
				"  %c = icmp eq i64 %x, 5\n" + branch + ends,
		},
		{
			name: "a variable whose loads are aligned keeps its alignment",
			body: "  %s = alloca i16, align 2\n  %x = load i16, ptr %s, align 2\n  %c = icmp eq i16 %x, 5\n" + branch + ends,
		},
		{
			name: "words that differ, of the least alignment",
			body: loads + differs + branch + ends,
			want: loads + differs +
				"  %word.0 = getelementptr i8, ptr %p, i64 0\n  %word.1 = load i8, ptr %word.0, align 1\n" +
				"  %word.2 = getelementptr i8, ptr %q, i64 0\n  %word.3 = load i8, ptr %word.2, align 1\n" +
				"  %word.4 = icmp eq i8 %word.1, %word.3\n  br i1 %word.4, label %word.5, label %a\nword.5:\n" +
				"  %word.6 = getelementptr i8, ptr %p, i64 1\n  %word.7 = load i8, ptr %word.6, align 1\n" +
				"  %word.8 = getelementptr i8, ptr %q, i64 1\n  %word.9 = load i8, ptr %word.8, align 1\n" +
				"  %word.10 = icmp eq i8 %word.7, %word.9\n  br i1 %word.10, label %word.11, label %a\nword.11:\n" +
				"  %word.12 = getelementptr i8, ptr %p, i64 2\n  %word.13 = load i8, ptr %word.12, align 1\n" +
				"  %word.14 = getelementptr i8, ptr %q, i64 2\n  %word.15 = load i8, ptr %word.14, align 1\n" +
				"  %word.16 = icmp eq i8 %word.13, %word.15\n  br i1 %word.16, label %word.17, label %a\nword.17:\n" +
				"  %word.18 = getelementptr i8, ptr %p, i64 3\n  %word.19 = load i8, ptr %word.18, align 1\n" +
				"  %word.20 = getelementptr i8, ptr %q, i64 3\n  %word.21 = load i8, ptr %word.20, align 1\n" +
				"  %word.22 = icmp ne i8 %word.19, %word.21\n  br i1 %word.22, label %a, label %b\n" +
				"a:\n  %r = phi i32 [ 1, %word.17 ], [ 1, %entry ], [ 1, %word.5 ], [ 1, %word.11 ]\n" +
				"  ret i32 %r\nb:\n  ret i32 2\n",
		},
		{
			name: "a word equal to a constant",
			body: "  %x = load i32, ptr %p, align 2\n  %c = icmp eq i32 %x, -65536\n" + branch + ends,
			want: "  %x = load i32, ptr %p, align 2\n  %c = icmp eq i32 %x, -65536\n" +
				"  %word.0 = getelementptr i8, ptr %p, i64 0\n  %word.1 = load i16, ptr %word.0, align 2\n" +
				"  %word.2 = icmp eq i16 %word.1, 0\n  br i1 %word.2, label %word.3, label %b\nword.3:\n" +
				"  %word.4 = getelementptr i8, ptr %p, i64 2\n  %word.5 = load i16, ptr %word.4, align 2\n" +
				"  %word.6 = icmp eq i16 %word.5, 65535\n  br i1 %word.6, label %a, label %b\n" +
				"a:\n  %r = phi i32 [ 1, %word.3 ]\n  ret i32 %r\nb:\n  ret i32 2\n",
		},
		{
			name: "memory written since",
			body: loads + "  store i8 0, ptr %q, align 1\n" + differs + branch + ends,
		},
		{
			name: "volatile loads",
			body: "  %x = load volatile i32, ptr %p, align 1\n  %c = icmp ne i32 %x, 5\n" + branch + ends,
		},
		{
			name: "an order, and a value that is computed",
			body: loads + "  %c = icmp ult i32 %x, %y\n" + branch + "a:\n  %z = add i32 %x, 1\n  %d = icmp eq i32 %y, %z\n" +
				"  br i1 %d, label %b, label %b\nb:\n  ret i32 2\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				tt.want = tt.body
			}
			run := func(body string, stage func(*ir.Module)) string {
				m, err := ir.Parse("define i32 @prog(ptr %p, ptr %q) {\nentry:\n" + body + "}\n")
				if err != nil {
					t.Fatal(err)
				}
				stage(m)
				return ir.Serialize(m)
			}
			if got, want := run(tt.body, wordComparisonsModule), run(tt.want, func(*ir.Module) {}); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
