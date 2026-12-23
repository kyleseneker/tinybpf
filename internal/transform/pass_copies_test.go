package transform

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestCopiesModule(t *testing.T) {
	const (
		lookup = "  %v = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %k)\n"
		loop   = "  br label %copy.0.loop\ncopy.0.loop:\n" +
			"  %copy.1 = phi i64 [ 0, %entry ], [ %copy.3, %copy.0.loop ]\n"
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
			name: "lengths known only at run time and volatile copies",
			body: call("memcpy", "%p", "%q", "%n") +
				"  call void @llvm.memcpy.p0.p0.i64(ptr %p, ptr %q, i64 16, i1 true)\n" +
				"  call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 %n, i1 false)\n",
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
					"define i32 @prog(ptr %p, ptr %q, ptr %k, i64 %n) {\nentry:\n" + body + "  ret i32 0\n}\n")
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
		{"%step", "%t", true, true},
		{"%step", "%s", false, false},
		{"getelementptr (i8, ptr @g, i64 8)", "@g", false, true},
	}
	m, err := ir.Parse(body)
	if err != nil {
		t.Fatal(err)
	}
	w := &copyWriter{layout: newIRLayout(m), globals: m.GlobalsByName(), defs: ssaDefs(m.Functions[0])}
	for _, tt := range tests {
		dst, src := w.address(ir.Operand{Type: "ptr", Value: tt.dst}), w.address(ir.Operand{Type: "ptr", Value: tt.src})
		if up, down := directions(dst, src, 32); up != tt.up || down != tt.down {
			t.Errorf("directions(%s, %s) = %v, %v, want %v, %v", tt.dst, tt.src, up, down, tt.up, tt.down)
		}
	}
}
