package transform

import (
	"bytes"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCopiesModule(t *testing.T) {
	const (
		lookup = "  %v = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %k)\n"
		loop   = "  br label %copy.0.loop\ncopy.0.loop:\n" +
			"  %copy.1 = phi i64 [ 0, %entry ], [ %copy.3, %copy.0.loop ]\n"
		rest = "  %left = sub nuw i64 15, %n\n  %size = call i64 @llvm.umin.i64(i64 %left, i64 %i)\n" +
			"  %a = getelementptr i8, ptr @g, i64 %n\n  %b = getelementptr i8, ptr %a, i64 1\n"
		above = "  %c = icmp ne i64 %n, 8\n  %size = zext i1 %c to i64\n  %a = getelementptr i8, ptr @g, i64 %n\n" +
			"  %b = getelementptr i8, ptr %a, i64 8\n"
		one  = "  %c = icmp ne i64 %n, 16\n  %size = zext i1 %c to i64\n  %a = getelementptr i8, ptr @g, i64 %n\n"
		four = "  %c = icmp ult i64 %n, 13\n  %size = select i1 %c, i64 4, i64 0\n  %a = getelementptr i8, ptr %p, i64 %n\n"
	)
	// steps returns the loads and stores of the pieces at, each an offset and a width, from src to dst, or the stores of 0
	// if src is "", which name their values from %copy.n on.
	steps := func(n int, dst, src string, at ...[2]any) string {
		var b strings.Builder
		for _, p := range at {
			bits, value := p[1].(int)*8, "0"
			if src != "" {
				value = fmt.Sprintf("%%copy.%d", n+1)
				fmt.Fprintf(&b, "  %%copy.%d = getelementptr i8, ptr %s, i64 %v\n  %s = load i%d, ptr %%copy.%d, align %d\n",
					n, src, p[0], value, bits, n, p[1])
				n += 2
			}
			fmt.Fprintf(&b, "  %%copy.%d = getelementptr i8, ptr %s, i64 %v\n  store i%d %s, ptr %%copy.%d, align %d\n",
				n, dst, p[0], bits, value, n, p[1])
			n++
		}
		return b.String()
	}
	next := func(by, last int) string {
		return fmt.Sprintf("  %%copy.2 = add i64 %%copy.1, %d\n"+
			"  %%copy.3 = call i64 asm sideeffect \"\", \"=r,0\"(i64 %%copy.2) nounwind\n"+
			"  %%copy.4 = icmp eq i64 %%copy.1, %d\n  br i1 %%copy.4, label %%copy.0.end, label %%copy.0.loop\ncopy.0.end:\n", by, last)
	}
	bytes := make([][2]any, 12) // twelve single bytes
	for i := range bytes {
		bytes[i] = [2]any{i, 1}
	}
	reversed := slices.Clone(bytes)
	slices.Reverse(reversed)
	stores := func(dst string, values ...[3]any) string { // each an offset, a width, and a value
		var b strings.Builder
		for i, v := range values {
			fmt.Fprintf(&b, "  %%copy.%d = getelementptr i8, ptr %s, i64 %v\n  store i%d %v, ptr %%copy.%d, align %d\n",
				i, dst, v[0], v[1].(int)*8, v[2], i, v[1])
		}
		return b.String()
	}
	// from returns text with each #i named copy.n+i.
	from := func(n int, text string) string {
		return regexp.MustCompile(`#\d+`).ReplaceAllStringFunc(text, func(name string) string {
			i, _ := strconv.Atoi(name[1:])
			return fmt.Sprintf("copy.%d", n+i)
		})
	}
	unlink := func(n int, size string) string {
		return from(n, "  %#0 = call i64 asm sideeffect \"$0 *= 1\", \"=r,0\"(i64 "+size+") nounwind\n")
	}
	// words returns the loop in block over the words of size, which names its values from %copy.n on. word is what it does
	// with the one that ends at %#4.
	words := func(n int, block, at, size string, width int, word ...string) string {
		return from(n, fmt.Sprintf("  %%#0 = add nuw nsw i64 %[1]s, %[2]d\n"+
			"  %%#1 = call i64 asm sideeffect \"\", \"=r,0\"(i64 %%#0) nounwind\n"+
			"  %%#2 = icmp uge i64 %[3]s, %%#1\n  br i1 %%#2, label %%#3.loop, label %%#3.end\n#3.loop:\n"+
			"  %%#4 = phi i64 [ %%#1, %[4]s ], [ %%#6, %%#3.loop ]\n%[5]s"+
			"  %%#5 = add nuw nsw i64 %%#4, %[2]d\n"+
			"  %%#6 = call i64 asm sideeffect \"\", \"=r,0\"(i64 %%#5) nounwind\n"+
			"  %%#7 = icmp uge i64 %[3]s, %%#6\n  br i1 %%#7, label %%#3.loop, label %%#3.end\n#3.end:\n"+
			"  %%#8 = phi i64 [ %%#1, %[4]s ], [ %%#6, %%#3.loop ]\n"+
			"  %%#9 = sub nuw nsw i64 %%#8, %[2]d\n", at, width, size, block, strings.Join(word, "")))
	}
	// up copies the word of so many bytes that ends at %#4 from %q to %p.
	up := func(width int) string {
		return fmt.Sprintf("  %%#10 = getelementptr i8, ptr %%q, i64 %%#4\n  %%#11 = getelementptr i8, ptr %%#10, i64 -%[1]d\n"+
			"  %%#12 = load i%[2]d, ptr %%#11, align %[1]d\n  %%#13 = getelementptr i8, ptr %%p, i64 %%#4\n"+
			"  %%#14 = getelementptr i8, ptr %%#13, i64 -%[1]d\n  store i%[2]d %%#12, ptr %%#14, align %[1]d\n", width, 8*width)
	}
	// down copies the word of so many bytes that is %#4 before the end, size, from src to dst.
	down := func(size, dst, src string, width int) string {
		return fmt.Sprintf("  %%#10 = sub nuw nsw i64 %[1]s, %%#4\n  %%#11 = getelementptr i8, ptr %[3]s, i64 %%#10\n"+
			"  %%#12 = load i%[5]d, ptr %%#11, align %[4]d\n  %%#13 = getelementptr i8, ptr %[2]s, i64 %%#10\n"+
			"  store i%[5]d %%#12, ptr %%#13, align %[4]d\n", size, dst, src, width, 8*width)
	}
	call := func(name, dst, src string, size any) string {
		return fmt.Sprintf("  call void @llvm.%s.p0.p0.i64(ptr %s, ptr %s, i64 %v, i1 false)\n", name, dst, src, size)
	}
	memset := func(dst string, size int) string {
		return fmt.Sprintf("  call void @llvm.memset.p0.i64(ptr %s, i8 0, i64 %d, i1 false)\n", dst, size)
	}
	tests := []struct {
		name string
		body string // what the entry block of prog starts with
		want string // what the stage makes of it, or "" if it leaves it
	}{
		{
			name: "each load stored before the next, as wide as the call's alignments allow",
			body: call("memcpy", "align 8 %p", "align 4 %q", 11),
			want: steps(0, "%p", "%q", [2]any{0, 4}, [2]any{4, 4}, [2]any{8, 2}, [2]any{10, 1}),
		},
		{
			name: "a map's value to a local variable",
			body: "  %s = alloca [14 x i8], align 1\n" + lookup + call("memmove", "align 1 %s", "align 1 %v", 14),
			want: "  %s = alloca [14 x i8], align 8\n" + lookup + steps(0, "%s", "%v", [2]any{0, 8}, [2]any{8, 4}, [2]any{12, 2}),
		},
		{
			name: "to a constant address",
			body: call("memcpy", "getelementptr inbounds nuw (i8, ptr @g, i64 4)", "align 8 %p", 12),
			want: steps(0, "getelementptr inbounds nuw (i8, ptr @g, i64 4)", "%p", [2]any{0, 4}, [2]any{4, 4}, [2]any{8, 4}),
		},
		{
			name: "a constant string",
			body: call("memmove", "align 4 %p", "@s", 7),
			want: stores("%p", [3]any{0, 4, 0x64636261}, [3]any{4, 2, 0xff0a}, [3]any{6, 1, 0x65}),
		},
		{
			name: "part of a constant string",
			body: call("memcpy", "align 8 %p", "getelementptr (i8, ptr @s, i64 2)", 4),
			want: stores("%p", [3]any{0, 4, 0xff0a6463}),
		},
		{
			name: "more than a constant string",
			body: call("memcpy", "align 8 %p", "align 8 @s", 8),
			want: steps(0, "%p", "@s", [2]any{0, 8}),
		},
		{
			name: "a constant string that only a loop copies",
			body: call("memcpy", "%p", "@long", 200),
			want: loop + steps(5, "%p", "@long", [2]any{"%copy.1", 1}) + next(1, 199),
		},
		{
			name: "up in one object",
			body: "  %a = getelementptr i8, ptr %p, i64 1\n" + call("memmove", "%a", "%p", 12),
			want: "  %a = getelementptr i8, ptr %p, i64 1\n" + steps(0, "%a", "%p", reversed...),
		},
		{
			name: "down in one object",
			body: "  %a = getelementptr i8, ptr %p, i64 1\n" + call("memmove", "%p", "%a", 12),
			want: "  %a = getelementptr i8, ptr %p, i64 1\n" + steps(0, "%p", "%a", bytes...),
		},
		{
			name: "between addresses that may overlap, through registers",
			body: call("memmove", "align 8 %p", "align 8 %q", 16),
			want: "  %copy.0 = getelementptr i8, ptr %q, i64 0\n  %copy.1 = load i64, ptr %copy.0, align 8\n" +
				"  %copy.2 = getelementptr i8, ptr %q, i64 8\n  %copy.3 = load i64, ptr %copy.2, align 8\n" +
				"  %copy.4 = getelementptr i8, ptr %p, i64 0\n  store i64 %copy.1, ptr %copy.4, align 8\n" +
				"  %copy.5 = getelementptr i8, ptr %p, i64 8\n  store i64 %copy.3, ptr %copy.5, align 8\n",
		},
		{
			name: "between addresses that may overlap, through a variable",
			body: call("memmove", "%p", "%q", 12),
			want: "  %copy.0 = alloca [12 x i8], align 8\n" + steps(1, "%copy.0", "%q", bytes...) +
				steps(37, "%p", "%copy.0", bytes...),
		},
		{
			name: "between addresses that may overlap, by comparing them",
			body: call("memmove", "align 8 %p", "align 8 %q", 136),
			want: func() string {
				var up [][2]any
				for at := 0; at < 136; at += 8 {
					up = append(up, [2]any{at, 8})
				}
				down := slices.Clone(up)
				slices.Reverse(down)
				return "  %copy.0 = icmp ule ptr %p, %q\n  br i1 %copy.0, label %copy.1.up, label %copy.1.down\ncopy.1.up:\n" +
					steps(2, "%p", "%q", up...) + "  br label %copy.1.end\ncopy.1.down:\n" + steps(53, "%p", "%q", down...) +
					"  br label %copy.1.end\ncopy.1.end:\n"
			}(),
		},
		{
			name: "a loop, which splits the block a phi names",
			body: call("memcpy", "align 8 %p", "align 8 %q", 1036) + "  br label %x\nx:\n  %i = phi i64 [ 0, %entry ]\n",
			want: loop + steps(5, "%p", "%q", [2]any{"%copy.1", 8}) + next(8, 1024) + steps(8, "%p", "%q", [2]any{1032, 4}) +
				"  br label %x\nx:\n  %i = phi i64 [ 0, %copy.0.end ]\n",
		},
		{
			name: "a fill that llc compiles",
			body: memset("align 8 %p", 1024),
		},
		{
			name: "a fill that llc does not compile",
			body: memset("align 8 %p", 1023),
			want: loop + steps(5, "%p", "", [2]any{"%copy.1", 8}) + next(8, 1008) +
				steps(6, "%p", "", [2]any{1016, 4}, [2]any{1020, 2}, [2]any{1022, 1}),
		},
		{
			name: "a fill that known alignment makes short",
			body: lookup + memset("align 1 %v", 130),
			want: lookup + steps(0, "%v", "", func() (at [][2]any) {
				for i := 0; i < 128; i += 8 {
					at = append(at, [2]any{i, 8})
				}
				return append(at, [2]any{128, 2})
			}()...),
		},
		{
			name: "a fill of a byte that is a negative number",
			body: "  call void @llvm.memset.p0.i64(ptr %p, i8 -2, i64 129, i1 false)\n",
			want: loop + "  %copy.5 = getelementptr i8, ptr %p, i64 %copy.1\n  store i8 254, ptr %copy.5, align 1\n" + next(1, 128),
		},
		{
			name: "a length known only at run time, in words and then in what is left",
			body: call("memcpy", "align 2 %p", "align 4 %q", "%n"),
			want: unlink(0, "%n") + words(1, "%entry", "0", "%copy.0", 2, up(2)) +
				words(16, "%copy.4.end", "%copy.10", "%copy.0", 1, up(1)),
		},
		{
			name: "a length that is a loop's index times itself, in words and then in bytes",
			body: "  br label %x\nx:\n  %j = phi i64 [ %n, %entry ]\n  %b = mul i64 %j, %j\n" +
				call("memcpy", "align 8 %p", "align 8 %q", "%b"),
			want: "  br label %x\nx:\n  %j = phi i64 [ %n, %entry ]\n  %b = mul i64 %j, %j\n" + unlink(0, "%b") +
				words(1, "%x", "0", "%copy.0", 8, up(8)) + words(16, "%copy.4.end", "%copy.10", "%copy.0", 1, up(1)),
		},
		{
			name: "a length known only at run time up in one object",
			body: "  %a = getelementptr i8, ptr %p, i64 1\n" + call("memmove", "%a", "%p", "%n"),
			want: "  %a = getelementptr i8, ptr %p, i64 1\n" + unlink(0, "%n") +
				words(1, "%entry", "0", "%copy.0", 1, down("%copy.0", "%a", "%p", 1)),
		},
		{
			name: "a length known only at run time between addresses that may overlap",
			body: "  %b = shl i64 %n, 2\n" + call("memmove", "align 8 %p", "align 8 %q", "%b"),
			want: "  %b = shl i64 %n, 2\n  %copy.0 = icmp ule ptr %p, %q\n" +
				"  br i1 %copy.0, label %copy.1.up, label %copy.1.down\ncopy.1.up:\n" + unlink(2, "%b") +
				words(3, "%copy.1.up", "0", "%copy.2", 8, up(8)) + words(18, "%copy.6.end", "%copy.12", "%copy.2", 4, up(4)) +
				"  br label %copy.1.end\ncopy.1.down:\n" + unlink(33, "%b") +
				words(34, "%copy.1.down", "0", "%copy.33", 4, down("%copy.33", "%p", "%q", 4)) +
				"  br label %copy.1.end\ncopy.1.end:\n",
		},
		{
			name: "a fill of a number of elements known only at run time",
			body: "  %b = mul i64 %n, 12\n  call void @llvm.memset.p0.i64(ptr align 4 %p, i8 7, i64 %b, i1 false)\n",
			want: "  %b = mul i64 %n, 12\n" + unlink(0, "%b") + words(1, "%entry", "0", "%copy.0", 4,
				"  %#10 = getelementptr i8, ptr %p, i64 %#4\n  %#11 = getelementptr i8, ptr %#10, i64 -4\n"+
					"  store i32 117901063, ptr %#11, align 4\n"),
		},
		{
			name: "the rest of an array",
			body: rest + "  call void @llvm.memset.p0.i64(ptr %b, i8 0, i64 %size, i1 false)\n",
			want: rest + unlink(0, "%size") + words(1, "%entry", "0", "%copy.0", 1,
				"  %#10 = call i64 asm \"$0 += $2\", \"=r,0,r\"(i64 %#4, i64 %n)\n"+
					"  %#11 = call i64 asm \"if $0 <= $2 goto +1\\0A$0 = $2\", \"=r,0,i\"(i64 %#10, i64 15)\n"+
					"  %#12 = getelementptr i8, ptr @g, i64 %#11\n  store i8 0, ptr %#12, align 1\n"),
		},
		{
			name: "one byte or none",
			body: one + call("memcpy", "%a", "@s", "%size"),
			want: one + "  %copy.1 = icmp ult i64 %n, 16\n  br i1 %copy.1, label %copy.0.then, label %copy.0.not\ncopy.0.not:\n" +
				"  %copy.2 = icmp ugt i64 %n, 16\n  br i1 %copy.2, label %copy.0.then, label %copy.0.end\ncopy.0.then:\n" +
				"  %copy.3 = call i64 asm \"if $0 <= $2 goto +1\\0A$0 = $2\", \"=r,0,i\"(i64 %n, i64 15)\n" +
				"  %copy.4 = getelementptr i8, ptr @g, i64 %copy.3\n  %copy.5 = getelementptr i8, ptr %copy.4, i64 0\n" +
				"  store i8 97, ptr %copy.5, align 1\n  br label %copy.0.end\ncopy.0.end:\n",
		},
		{
			name: "one byte or none, a constant more than an index that may be negative",
			body: above + call("memcpy", "%b", "@s", "%size"),
			want: above + "  %copy.1 = icmp ult i64 %n, 8\n  br i1 %copy.1, label %copy.0.then, label %copy.0.not\ncopy.0.not:\n" +
				"  %copy.2 = icmp ugt i64 %n, 8\n  br i1 %copy.2, label %copy.0.then, label %copy.0.end\ncopy.0.then:\n" +
				"  %copy.3 = add i64 %n, 8\n" +
				"  %copy.4 = call i64 asm \"if $0 <= $2 goto +1\\0A$0 = $2\", \"=r,0,i\"(i64 %copy.3, i64 15)\n" +
				"  %copy.5 = getelementptr i8, ptr @g, i64 %copy.4\n  %copy.6 = getelementptr i8, ptr %copy.5, i64 0\n" +
				"  store i8 97, ptr %copy.6, align 1\n  br label %copy.0.end\ncopy.0.end:\n",
		},
		{
			name: "a constant number of bytes or none, which llc fills",
			body: four + "  call void @llvm.memset.p0.i64(ptr %a, i8 0, i64 %size, i1 false)\n",
			want: four + "  br i1 %c, label %copy.0.then, label %copy.0.end\ncopy.0.then:\n" + memset("%a", 4) +
				"  br label %copy.0.end\ncopy.0.end:\n",
		},
		{
			name: "volatile copies and fills",
			body: "  call void @llvm.memcpy.p0.p0.i64(ptr %p, ptr %q, i64 16, i1 true)\n" +
				"  call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 %n, i1 true)\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				tt.want = tt.body
			}
			run := func(body string, stage func(*ir.Module)) string {
				m, err := ir.Parse("@g = global [16 x i8] zeroinitializer, align 8\n" +
					"@s = constant [7 x i8] c\"abcd\\0A\\FFe\", align 1\n" +
					"@long = constant [200 x i8] c\"" + strings.Repeat("x", 200) + "\", align 1\n" +
					"define i32 @prog(ptr %p, ptr %q, ptr %k, i64 %n, i64 %i) {\nentry:\n" + body + "  ret i32 0\n}\n")
				if err != nil {
					t.Fatal(err)
				}
				stage(m)
				return ir.Serialize(m)
			}
			got, want := run(tt.body, copiesModule), run(tt.want, func(*ir.Module) {})
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestSplat(t *testing.T) {
	for fill := range 256 {
		for _, width := range []int{1, 2, 4, 8} {
			want := new(big.Int).SetBytes(bytes.Repeat([]byte{byte(fill)}, width)).String()
			if got := splat(byte(fill), width); got != want {
				t.Errorf("splat(%d, %d) = %s, want %s", fill, width, got, want)
			}
		}
	}
}

func TestDirections(t *testing.T) {
	const body = `@g = global [64 x i8] zeroinitializer
@h = global [64 x i8] zeroinitializer
define i32 @prog(ptr %p, ptr %q, i64 %n, i1 %c) {
entry:
  %s = alloca [64 x i8]
  %t = alloca [64 x i8]
  %v = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %p)
  %w = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %q)
  %v8 = getelementptr i8, ptr %v, i64 8
  %w8 = getelementptr i8, ptr %w, i64 8
  %p8 = getelementptr i8, ptr %p, i64 8
  %p32 = getelementptr i8, ptr %p, i64 32
  %pn = getelementptr i8, ptr %p, i64 %n
  %sn = getelementptr i8, ptr %s, i64 %n
  %either = select i1 %c, ptr %s, ptr %v
  %d32 = load i32, ptr %p
  %d = zext i32 %d32 to i64
  %data = inttoptr i64 %d to ptr
  %e = add i64 %d, 14
  %eth = inttoptr i64 %e to ptr
  %number = inttoptr i64 %n to ptr
  br label %loop
loop:
  %step = phi ptr [ %s, %entry ], [ %more, %loop ]
  %last = phi ptr [ %v, %entry ], [ %w, %loop ]
  %more = getelementptr i8, ptr %step, i64 8
  br i1 %c, label %loop, label %end
end:
  ret i32 0
}
`
	tests := []struct {
		dst, src string
		up, down bool // whether 32 bytes can be copied so
	}{
		{"%s", "%t", true, true},
		{"%sn", "%t", true, true},
		{"%s", "@g", true, true},
		{"@h", "@g", true, true},
		{"@g", "%v", true, true},
		{"%v", "%sn", true, true},
		{"%v", "%w", true, true},
		{"%v8", "%w8", true, true},
		{"%v", "%w8", false, false},
		{"%v", "%v8", true, false},
		{"%v8", "%v", false, true},
		{"%last", "%w", true, true},
		{"%last", "%v8", false, false},
		{"%p", "%p", true, true},
		{"%p8", "%p", false, true},
		{"%p", "%p8", true, false},
		{"%p", "%p32", true, true},
		{"%p32", "%p", true, true},
		{"%pn", "%p", false, false},
		{"%p", "%q", false, false},
		{"%p", "%v", false, false},
		{"%either", "@g", true, true},
		{"%either", "%s", true, true},
		{"%either", "%sn", false, false},
		{"%data", "%s", true, true},
		{"%v", "%eth", true, true},
		{"%data", "%eth", false, false},
		{"%number", "%s", false, false},
		{"%step", "%t", true, true},
		{"%step", "%s", false, false},
		{"getelementptr (i8, ptr @g, i64 8)", "@g", false, true},
	}
	m, err := ir.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	p := newPlaces(m).of(m.Functions[0])
	for _, tt := range tests {
		dst, src := p.address(ir.Operand{Type: "ptr", Value: tt.dst}), p.address(ir.Operand{Type: "ptr", Value: tt.src})
		if up, down := directions(dst, src, 32); up != tt.up || down != tt.down {
			t.Errorf("directions(%s, %s) = %v, %v, want %v, %v", tt.dst, tt.src, up, down, tt.up, tt.down)
		}
	}
}
