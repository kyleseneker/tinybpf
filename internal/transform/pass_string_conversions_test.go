package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestStringConversionsModule(t *testing.T) {
	const (
		convert = "  %s = call %str @runtime.stringFromBytes(ptr %p, i64 %n, i64 %n, ptr undef), !dbg !5\n" +
			"  %data = extractvalue %str %s, 0\n  %len = extractvalue %str %s, 1\n"
		inPlace = "  %converted.0.data = insertvalue %str undef, ptr %p, 0, !dbg !5\n" +
			"  %s = insertvalue %str %converted.0.data, i64 %n, 1, !dbg !5\n" +
			"  %data = extractvalue %str %s, 0\n  %len = extractvalue %str %s, 1\n"
		compare   = " = call i1 @runtime.stringEqual(ptr %data, i64 %len, ptr @get, i64 4, ptr undef)\n"
		write     = "  store i8 0, ptr %q, align 1\n"
		functions = `
define i1 @reads(ptr %s, i64 %n) {
entry:
  %short = icmp ult i64 %n, 4
  br i1 %short, label %panics, label %equal
equal:
  %e = call i1 @runtime.stringEqual(ptr %s, i64 4, ptr @get, i64 4, ptr undef)
  ret i1 %e
panics:
  call void @runtime.slicePanic(ptr undef)
  unreachable
}
define i1 @calls(ptr %s, i64 %n) {
entry:
  %e = call i1 @reads(ptr %s, i64 %n)
  ret i1 %e
}
define i1 @writes(ptr %s, i64 %n) {
entry:
  store i64 %n, ptr @length, align 8
  ret i1 true
}
define ptr @part(ptr %s, i64 %n) {
entry:
  %p = getelementptr i8, ptr %s, i64 1
  ret ptr %p
}
define i1 @recurses(ptr %s, i64 %n) {
entry:
  %e = call i1 @recurses(ptr %s, i64 %n)
  ret i1 %e
}
declare i64 @llvm.bswap.i64(i64) #0
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1) #1
attributes #0 = { nounwind willreturn memory(none) }
attributes #1 = { nounwind willreturn memory(argmem: write) }
`
		constant4 = "  %slice = insertvalue { ptr, i64, i64 } undef, i64 4, 1\n  %four = extractvalue { ptr, i64, i64 } %slice, 1\n"
	)
	tests := []struct {
		name string
		body string // what the entry block of prog starts with
		want string // what the stage makes of it, or "" if it leaves it
	}{
		{
			name: "compared in the next blocks, as by a switch",
			body: convert + "  %a" + compare + "  br i1 %a, label %x, label %y\nx:\n" + write + "  br label %y\ny:\n",
			want: inPlace + "  %a" + compare + "  br i1 %a, label %x, label %y\nx:\n" + write + "  br label %y\ny:\n",
		},
		{
			name: "a part and a byte read",
			body: convert + "  %at = getelementptr inbounds i8, ptr %data, i64 1\n  %b = load i8, ptr %at, align 1\n" +
				"  %part = insertvalue %str %s, i64 2, 1\n  %d = extractvalue %str %part, 0\n" +
				"  %c = call i1 @runtime.stringLess(ptr %d, i64 2, ptr %at, i64 1, ptr undef)\n",
			want: inPlace + "  %at = getelementptr inbounds i8, ptr %data, i64 1\n  %b = load i8, ptr %at, align 1\n" +
				"  %part = insertvalue %str %s, i64 2, 1\n  %d = extractvalue %str %part, 0\n" +
				"  %c = call i1 @runtime.stringLess(ptr %d, i64 2, ptr %at, i64 1, ptr undef)\n",
		},
		{
			name: "compared before a write",
			body: convert + "  %a" + compare + write,
			want: inPlace + "  %a" + compare + write,
		},
		{
			name: "compared after a write",
			body: convert + write + "  %a" + compare,
		},
		{
			name: "compared after a write in the block of the conversion",
			body: convert + write + "  br label %x\nx:\n  %a" + compare,
		},
		{
			name: "compared after a write in a block between",
			body: convert + "  br i1 %c, label %x, label %y\nx:\n" + write + "  br label %y\ny:\n  %a" + compare,
		},
		{
			name: "compared before a write in a loop",
			body: convert + "  br label %x\nx:\n  %a" + compare + write + "  br i1 %a, label %x, label %y\ny:\n",
		},
		{
			name: "converted and compared before a write in a loop",
			body: "  br label %x\nx:\n" + convert + "  br label %y\ny:\n  %a" + compare + write + "  br i1 %a, label %x, label %z\nz:\n",
			want: "  br label %x\nx:\n" + inPlace + "  br label %y\ny:\n  %a" + compare + write + "  br i1 %a, label %x, label %z\nz:\n",
		},
		{
			name: "compared after an LLVM intrinsic that writes nothing",
			body: convert + "  %swapped = call i64 @llvm.bswap.i64(i64 %n)\n  %a" + compare,
			want: inPlace + "  %swapped = call i64 @llvm.bswap.i64(i64 %n)\n  %a" + compare,
		},
		{
			name: "compared after an LLVM intrinsic that writes",
			body: convert + "  call void @llvm.memset.p0.i64(ptr %q, i8 0, i64 4, i1 false)\n  %a" + compare,
		},
		{
			name: "compared after a call",
			body: convert + "  call void @other(ptr undef)\n  %a" + compare,
		},
		{
			name: "given to a helper",
			body: convert + "  call void @other(ptr %data)\n",
		},
		{
			name: "given to functions that only read, one by a call of another",
			body: convert + "  %a = call i1 @reads(ptr %data, i64 %len)\n  %b = call i1 @calls(ptr %data, i64 %len)\n",
			want: inPlace + "  %a = call i1 @reads(ptr %data, i64 %len)\n  %b = call i1 @calls(ptr %data, i64 %len)\n",
		},
		{
			name: "given to a function that writes",
			body: convert + "  %a = call i1 @writes(ptr %data, i64 %len)\n",
		},
		{
			name: "given to a function that returns a part of it",
			body: convert + "  %a = call ptr @part(ptr %data, i64 %len)\n",
		},
		{
			name: "given to a function that calls itself",
			body: convert + "  %a = call i1 @recurses(ptr %data, i64 %len)\n",
		},
		{
			name: "stored",
			body: convert + "  store %str %s, ptr %q, align 8\n",
		},
		{
			name: "chosen, as by a loop's next pass",
			body: convert + "  %either = select i1 %c, ptr %data, ptr %q\n  %b = load i8, ptr %either, align 1\n",
		},
		{
			name: "stored, of a constant length",
			body: constant4 + "  %s = call %str @runtime.stringFromBytes(ptr %p, i64 %four, i64 %n, ptr undef), !dbg !5\n" +
				"  store %str %s, ptr %q, align 8\n",
			want: constant4 + "  %converted.0.copy = call ptr @runtime.alloc(i64 4, ptr null, ptr undef), !dbg !5\n" +
				"  call void @llvm.memcpy.p0.p0.i64(ptr %converted.0.copy, ptr %p, i64 4, i1 false), !dbg !5\n" +
				"  %converted.0.data = insertvalue %str undef, ptr %converted.0.copy, 0, !dbg !5\n" +
				"  %s = insertvalue %str %converted.0.data, i64 4, 1, !dbg !5\n  store %str %s, ptr %q, align 8\n",
		},
		{
			name: "strings to byte slices",
			body: "  %0 = call { ptr, i64, i64 } @runtime.stringToBytes(ptr @get, i64 4, ptr undef)\n" +
				"  %1 = call { ptr, i64, i64 } @runtime.stringToBytes(ptr %p, i64 %n, ptr undef)\n" +
				"  %2 = call { ptr, i64, i64 } @runtime.stringToBytes(ptr @get, i64 2, ptr undef)\n",
			want: "  %converted.0.copy = call ptr @runtime.alloc(i64 4, ptr null, ptr undef)\n" +
				"  call void @llvm.memcpy.p0.p0.i64(ptr %converted.0.copy, ptr @get, i64 4, i1 false)\n" +
				"  %converted.0.data = insertvalue { ptr, i64, i64 } undef, ptr %converted.0.copy, 0\n" +
				"  %converted.0.len = insertvalue { ptr, i64, i64 } %converted.0.data, i64 4, 1\n" +
				"  %0 = insertvalue { ptr, i64, i64 } %converted.0.len, i64 4, 2\n" +
				"  %1 = call { ptr, i64, i64 } @runtime.stringToBytes(ptr %p, i64 %n, ptr undef)\n" +
				"  %converted.1.copy = call ptr @runtime.alloc(i64 2, ptr null, ptr undef)\n" +
				"  call void @llvm.memcpy.p0.p0.i64(ptr %converted.1.copy, ptr @get, i64 2, i1 false)\n" +
				"  %converted.1.data = insertvalue { ptr, i64, i64 } undef, ptr %converted.1.copy, 0\n" +
				"  %converted.1.len = insertvalue { ptr, i64, i64 } %converted.1.data, i64 2, 1\n" +
				"  %2 = insertvalue { ptr, i64, i64 } %converted.1.len, i64 2, 2\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				tt.want = tt.body
			}
			run := func(body string, stage func(*ir.Module)) string {
				m, err := ir.Parse("define i32 @prog(ptr %p, ptr %q, i64 %n, i1 %c) {\nentry:\n" + body + "  ret i32 0\n}\n" + functions)
				if err != nil {
					t.Fatal(err)
				}
				stage(m)
				prog, _, _ := strings.Cut(ir.Serialize(m), "\n}\n")
				_, prog, _ = strings.Cut(prog, "define ") // after the declarations
				return prog
			}
			got, want := run(tt.body, stringConversionsModule), run(tt.want, func(*ir.Module) {})
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
