package transform

import (
	"fmt"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestArrayComparisonsModule(t *testing.T) {
	// words returns the comparisons of the words at, each an offset and a width, of x and y, which name their values from
	// %equal.n on and go to label end if one differs.
	words := func(n int, end, x, y string, at ...[2]any) string {
		var b strings.Builder
		for _, w := range at {
			fmt.Fprintf(&b, "  %%equal.%d = getelementptr i8, ptr %s, i64 %v\n  %%equal.%d = load i%d, ptr %%equal.%[1]d, align 1\n",
				n, x, w[0], n+1, w[1].(int)*8)
			fmt.Fprintf(&b, "  %%equal.%d = getelementptr i8, ptr %s, i64 %v\n  %%equal.%d = load i%d, ptr %%equal.%[1]d, align 1\n",
				n+2, y, w[0], n+3, w[1].(int)*8)
			fmt.Fprintf(&b, "  %%equal.%d = icmp eq i%d %%equal.%d, %%equal.%d\n  br i1 %%equal.%[1]d, label %%equal.%[5]d, "+
				"label %%equal.%[6]s\nequal.%[5]d:\n", n+4, w[1].(int)*8, n+1, n+3, n+5, end)
			n += 6
		}
		return b.String()
	}
	const (
		mac     = "  %v = load [6 x i8], ptr %p, align 1\n"
		where   = "  %equal.0 = getelementptr [6 x i8], ptr %p, i32 0\n"
		store   = "  store [6 x i8] %v, ptr %t, align 1\n"
		local   = "  %t = alloca [6 x i8], align 4\n"
		alloc   = "  %t = call ptr @runtime.alloc(i64 6, ptr null, ptr undef)\n"
		start   = "  call void @llvm.lifetime.start.p0(ptr %t)\n"
		write   = "  store i8 1, ptr %q, align 1\n"
		use     = "  %use = zext i1 %r to i32\n"
		compare = "  %r = call i1 @runtime.memequal(ptr %t, ptr %q, i64 6, ptr undef)\n"
	)
	// both compares 6 bytes of x and %q, with names from %equal.n on.
	both := func(n int, x string) string {
		return words(n+1, fmt.Sprint(n), x, "%q", [2]any{0, 4}, [2]any{4, 2}) +
			fmt.Sprintf("  br label %%equal.%[1]d\nequal.%[1]d:\n", n)
	}
	result := func(n int, from string) string {
		return fmt.Sprintf("  %%r = phi i1 [ false, %s ], [ false, %%equal.%d ], [ true, %%equal.%d ]\n", from, n+6, n+12)
	}
	tests := []struct {
		name string
		body string // what the entry block of prog starts with
		want string // what the stage makes of it, or "" if it leaves it
	}{
		{
			name: "words, and what is left",
			body: "  %r = call i1 @runtime.memequal(ptr %p, ptr %q, i64 23, ptr undef)\n" + use,
			want: words(1, "0", "%p", "%q", [2]any{0, 8}, [2]any{8, 8}, [2]any{16, 4}, [2]any{20, 2}, [2]any{22, 1}) +
				"  br label %equal.0\nequal.0:\n" +
				"  %r = phi i1 [ false, %entry ], [ false, %equal.6 ], [ false, %equal.12 ], [ false, %equal.18 ], " +
				"[ false, %equal.24 ], [ true, %equal.30 ]\n" + use,
		},
		{
			name: "many words in a loop",
			body: "  %r = call i1 @runtime.memequal(ptr %p, ptr %q, i64 138, ptr undef)\n",
			want: "  br label %equal.1\nequal.1:\n  %equal.2 = phi i64 [ 0, %entry ], [ %equal.3, %equal.11 ]\n" +
				words(6, "0", "%p", "%q", [2]any{"%equal.2", 8}) + "  %equal.3 = add nuw nsw i64 %equal.2, 8\n" +
				"  %equal.4 = icmp eq i64 %equal.3, 136\n  br i1 %equal.4, label %equal.5, label %equal.1\nequal.5:\n" +
				words(12, "0", "%p", "%q", [2]any{136, 2}) + "  br label %equal.0\nequal.0:\n" +
				"  %r = phi i1 [ false, %equal.1 ], [ false, %equal.5 ], [ true, %equal.17 ]\n",
		},
		{
			name: "arrays of no size",
			body: "  %r = call i1 @runtime.memequal(ptr %p, ptr %q, i64 0, ptr undef)\n",
			want: "  br label %equal.0\nequal.0:\n  %r = phi i1 [ true, %entry ]\n",
		},
		{
			name: "a result that nothing uses",
			body: "  call i1 @runtime.memequal(ptr %p, ptr %q, i64 6, ptr undef)\n",
			want: both(0, "%p"),
		},
		{
			name: "an array loaded into a variable, where it was",
			body: local + mac + start + store + compare,
			want: mac + where + both(1, "%equal.0") + result(1, "%entry"),
		},
		{
			name: "an array loaded into an allocation, written since, in a copy",
			body: mac + alloc + write + store + compare,
			want: "  %equal.1 = alloca [6 x i8]\n" + mac + where +
				"  call void @llvm.memcpy.p0.p0.i64(ptr %equal.1, ptr %equal.0, i64 6, i1 false)\n" + write +
				both(2, "%equal.1") + result(2, "%entry"),
		},
		{
			name: "a field of a struct",
			body: local + "  %s = load { i32, { i16, [6 x i8] } }, ptr %p, align 4\n" +
				"  %i = extractvalue { i32, { i16, [6 x i8] } } %s, 1\n  %v = extractvalue { i16, [6 x i8] } %i, 1\n" + store + compare,
			want: "  %s = load { i32, { i16, [6 x i8] } }, ptr %p, align 4\n" +
				"  %equal.0 = getelementptr { i32, { i16, [6 x i8] } }, ptr %p, i32 0, i32 1, i32 1\n" +
				"  %i = extractvalue { i32, { i16, [6 x i8] } } %s, 1\n  %v = extractvalue { i16, [6 x i8] } %i, 1\n" +
				both(1, "%equal.0") + result(1, "%entry"),
		},
		{
			name: "a variable that is written again",
			body: local + mac + store + "  store i8 0, ptr %t, align 1\n" + compare,
			want: local + mac + store + "  store i8 0, ptr %t, align 1\n" + both(0, "%t") + result(0, "%entry"),
		},
		{
			name: "a variable that is written after",
			body: local + mac + compare + store,
			want: local + mac + both(0, "%t") + result(0, "%entry") + store,
		},
		{
			name: "an array that a volatile load loads",
			body: local + "  %v = load volatile [6 x i8], ptr %p, align 1\n" + store + compare,
			want: local + "  %v = load volatile [6 x i8], ptr %p, align 1\n" + store + both(0, "%t") + result(0, "%entry"),
		},
		{
			name: "a length known only at run time",
			body: "  %r = call i1 @runtime.memequal(ptr %p, ptr %q, i64 %n, ptr undef)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				tt.want = tt.body
			}
			run := func(body string, stage func(*ir.Module)) string {
				m, err := ir.Parse("define i32 @prog(ptr %p, ptr %q, i64 %n) {\nentry:\n" + body + "  ret i32 0\n}\n")
				if err != nil {
					t.Fatal(err)
				}
				stage(m)
				return ir.Serialize(m)
			}
			want := run(tt.want, func(m *ir.Module) {
				if strings.Contains(tt.want, "@llvm.memcpy") {
					m.AddDeclaration(memcpyDecl)
				}
			})
			if got := run(tt.body, arrayComparisonsModule); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
