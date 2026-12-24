package transform

import (
	"fmt"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestStackArraysModule(t *testing.T) {
	const (
		load   = "  %n = load i64, ptr @n\n"
		byN    = load + "  %a = getelementptr i8, ptr %s, i64 %n\n"
		one    = "  store i8 1, ptr %a, align 1\n"
		read   = "  %v = load i8, ptr %a, align 1\n"
		buffer = "  %s = alloca [64 x i8], align 8\n"
		each   = "  %r = call i64 inttoptr (i64 181 to ptr)(i32 8, ptr @each, ptr "
	)
	// store returns the store of value to the width bytes at the offset from in to, which names its values from %array.n on.
	store := func(n int, to, from string, width int, value string) string {
		return fmt.Sprintf("  %%array.%[1]d = call i64 asm \"$0 >>= 3\\0A$0 <<= 3\", \"=r,0\"(i64 %[5]s)\n"+
			"  %%array.%[2]d = and i64 %[5]s, 7\n"+
			"  %%array.%[3]d = call i64 asm \"$0 += $2\", \"=r,0,r\"(i64 %%array.%[1]d, i64 %%array.%[2]d)\n"+
			"  %%array.%[4]d = getelementptr i8, ptr %[6]s, i64 %%array.%[3]d\n"+
			"  store i%[7]d %[8]s, ptr %%array.%[4]d, align %[9]d\n", n, n+1, n+2, n+3, from, to, 8*width, value, width)
	}
	tests := []struct {
		name string
		body string // of prog, which has a variable s of 64 bytes
		each string // the body of the function that prog has a helper call, if any
		want string // what is changed: of each if there is one, or of body
	}{
		{name: "a byte", body: byN + one, want: byN + store(0, "%s", "%n", 1, "1")},
		{
			name: "an element and a constant offset",
			body: byN + "  %b = getelementptr i8, ptr %a, i64 13\n  store i8 1, ptr %b, align 1\n",
			want: byN + "  %b = getelementptr i8, ptr %a, i64 13\n  %array.0 = add i64 %n, 13\n" + store(1, "%s", "%array.0", 1, "1"),
		},
		{
			name: "an element before the index",
			body: load + "  %a = getelementptr i32, ptr %s, i64 %n\n  %b = getelementptr i8, ptr %a, i64 -4\n" +
				"  store i32 %x, ptr %b, align 4\n",
			want: load + "  %a = getelementptr i32, ptr %s, i64 %n\n  %b = getelementptr i8, ptr %a, i64 -4\n" +
				"  %array.0 = mul i64 %n, 4\n  %array.1 = add i64 %array.0, -4\n" + store(2, "%s", "%array.1", 4, "%x"),
		},
		{
			name: "two indices, and a value that is not aligned",
			body: load + "  %a = getelementptr [8 x i8], ptr %s, i64 %n\n  %b = getelementptr i8, ptr %a, i64 %n\n" +
				"  store i16 %y, ptr %b, align 1\n",
			want: load + "  %a = getelementptr [8 x i8], ptr %s, i64 %n\n  %b = getelementptr i8, ptr %a, i64 %n\n" +
				"  %array.0 = mul i64 %n, 8\n  %array.1 = call i64 asm \"$0 += $2\", \"=r,0,r\"(i64 %n, i64 %array.0)\n" +
				"  %array.2 = lshr i16 %y, 0\n  %array.3 = trunc i16 %array.2 to i8\n" + store(4, "%s", "%array.1", 1, "%array.3") +
				"  %array.8 = lshr i16 %y, 8\n  %array.9 = trunc i16 %array.8 to i8\n  %array.10 = add i64 %array.1, 1\n" +
				store(11, "%s", "%array.10", 1, "%array.9"),
		},
		{
			name: "a fill",
			body: byN + "  call void @llvm.memset.p0.i64(ptr align 4 %a, i8 1, i64 6, i1 false)\n",
			want: byN + store(0, "%s", "%n", 4, "16843009") + "  %array.4 = add i64 %n, 4\n" + store(5, "%s", "%array.4", 2, "257"),
		},
		{
			name: "a fill of a byte that is a negative number",
			body: byN + "  call void @llvm.memset.p0.i64(ptr align 4 %a, i8 -1, i64 6, i1 false)\n",
			want: byN + store(0, "%s", "%n", 4, "4294967295") + "  %array.4 = add i64 %n, 4\n" + store(5, "%s", "%array.4", 2, "65535"),
		},
		{name: "whole words", body: load + "  %a = getelementptr i64, ptr %s, i64 %n\n  store i64 1, ptr %a, align 8\n"},
		{
			name: "an array of bytes, which it aligns",
			body: load + "  %t = alloca [16 x i8], align 1\n  %a = getelementptr i8, ptr %t, i64 %n\n" + one,
			want: load + "  %t = alloca [16 x i8], align 8\n  %a = getelementptr i8, ptr %t, i64 %n\n" + store(0, "%t", "%n", 1, "1"),
		},
		{name: "a volatile store", body: byN + "  store volatile i8 1, ptr %a, align 1\n"},
		{name: "a constant index", body: "  %t = alloca [16 x i8], align 1\n  %a = getelementptr i8, ptr %t, i64 12\n" + one},
		{
			name: "the index of a loop from 0",
			body: "  br label %loop\nloop:\n  %i = phi i64 [ 0, %entry ], [ %next, %loop ]\n" +
				"  %b = getelementptr i64, ptr %s, i64 %i\n  %a = getelementptr i8, ptr %b, i64 3\n" + one +
				"  %next = add i64 %i, 1\n  %c = icmp eq i64 %next, 8\n  br i1 %c, label %end, label %loop\nend:\n",
		},
		{name: "an address that may not be on the stack", body: load + "  %a = getelementptr i8, ptr %p, i64 %n\n" + one},
		{name: "a load", body: byN + read},
		{
			name: "a load at an index that llc may add with an or",
			body: load + "  %i = and i64 %n, 7\n  %a = getelementptr i8, ptr %s, i64 %i\n" + read,
			want: load + "  %i = and i64 %n, 7\n  %a = call ptr asm \"$0 += $2\", \"=r,0,r\"(ptr %s, i64 %i)\n" + read,
		},
		{
			name: "one of a larger element",
			body: load + "  %i = and i64 %n, 1\n  %a = getelementptr i32, ptr %s, i64 %i\n  %v = load i32, ptr %a, align 4\n",
			want: load + "  %i = and i64 %n, 1\n  %array.0 = mul i64 %i, 4\n" +
				"  %a = call ptr asm \"$0 += $2\", \"=r,0,r\"(ptr %s, i64 %array.0)\n  %v = load i32, ptr %a, align 4\n",
		},
		{name: "one of a global variable", body: load + "  %i = and i64 %n, 7\n  %a = getelementptr i8, ptr @g, i64 %i\n" + read},
		{
			name: "a callback's context",
			body: each + "%s, i64 0)\n",
			each: "  %a = getelementptr i8, ptr %ctx, i64 %i\n" + one,
			want: "  %a = getelementptr i8, ptr %ctx, i64 %i\n" + store(0, "%ctx", "%i", 1, "1"),
		},
		{
			name: "a variable that a callback's context points to",
			body: "  %c = alloca { ptr, ptr }, align 8\n  store ptr %p, ptr %c, align 8\n" +
				"  %f = getelementptr i8, ptr %c, i64 8\n  store ptr %s, ptr %f, align 8\n" + each + "%c, i64 0)\n",
			each: "  %f = getelementptr i8, ptr %ctx, i64 8\n  %of = load ptr, ptr %f, align 8\n" +
				"  %a = getelementptr i8, ptr %of, i64 %i\n" + one,
			want: "  %f = getelementptr i8, ptr %ctx, i64 8\n  %of = load ptr, ptr %f, align 8\n" +
				"  %a = getelementptr i8, ptr %of, i64 %i\n" + store(0, "%of", "%i", 1, "1"),
		},
		{
			name: "a map's value that a callback's context points to",
			body: "  %v = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %p)\n  %c = alloca ptr, align 8\n" +
				"  store ptr %v, ptr %c, align 8\n" + each + "%c, i64 0)\n",
			each: "  %of = load ptr, ptr %ctx, align 8\n  %a = getelementptr i8, ptr %of, i64 %i\n" + one,
		},
		{
			name: "the middle of a word that a callback's context points to",
			body: "  %b = getelementptr i8, ptr %s, i64 4\n  %c = alloca ptr, align 8\n  store ptr %b, ptr %c, align 8\n" +
				each + "%c, i64 0)\n",
			each: "  %of = load ptr, ptr %ctx, align 8\n  %a = getelementptr i8, ptr %of, i64 %i\n" + one,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			run := func(body, each string, stage func(*ir.Module)) string {
				src := "@n = global i64 0\n@g = global [16 x i8] zeroinitializer, align 1\n"
				if each != "" {
					src += "define i64 @each(i64 %i, ptr %ctx) {\nentry:\n" + each + "  ret i64 0\n}\n"
				}
				m := mustParse(t, src+"define i32 @prog(ptr %p, i32 %x, i16 %y) {\nentry:\n"+buffer+body+"  ret i32 0\n}\n")
				stage(m)
				return ir.Serialize(m)
			}
			body, each := tt.body, tt.each
			switch {
			case tt.want != "" && each != "":
				each = tt.want
			case tt.want != "":
				body = tt.want
			}
			got, want := run(tt.body, tt.each, stackArraysModule), run(body, each, func(*ir.Module) {})
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
