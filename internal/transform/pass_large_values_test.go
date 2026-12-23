package transform

import (
	"strings"
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestLargeValuesModule(t *testing.T) {
	const (
		callees = `
define internal i8 @reads([16 x i8] %a, i64 %i) #0 {
entry:
  %copy = alloca [16 x i8], align 1
  %at = getelementptr inbounds [16 x i8], ptr %copy, i64 0, i64 %i
  store [16 x i8] %a, ptr %copy, align 1
  %b = load i8, ptr %at, align 1
  ret i8 %b
}
define internal i64 @only([16 x i8] %a) {
entry:
  %n = extractvalue [16 x i8] %a, 3
  %r = zext i8 %n to i64
  ret i64 %r
}
`
		copyIn  = "  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %large.0, ptr align 1 %p, i64 16, i1 false)\n"
		address = "  %v = getelementptr i8, ptr %large.0, i64 0\n"
		slot    = "  %large.0 = alloca [16 x i8], align 8\n"
		load    = "  %v = load [16 x i8], ptr %p, align 1\n"
		write   = "  store i32 1, ptr %q, align 4\n"
	)
	tests := []struct {
		name string
		body string // what the entry block of prog starts with, or a function
		want string // what the stage makes of it, or "" if it leaves it
	}{
		{
			name: "eight scalars stay in registers",
			body: "  %v = load [8 x i8], ptr %p, align 1\n  store [8 x i8] %v, ptr %q, align 1\n",
		},
		{
			name: "copied before a write",
			body: load + "  store [16 x i8] %v, ptr %q, align 1\n",
			want: "  %v = getelementptr i8, ptr %p, i64 0\n" +
				"  call void @llvm.memmove.p0.p0.i64(ptr align 1 %q, ptr align 1 %v, i64 16, i1 false)\n",
		},
		{
			name: "copied after a write",
			body: load + write + "  store [16 x i8] %v, ptr %q, align 1\n",
			want: slot + address + copyIn + write +
				"  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %q, ptr align 1 %v, i64 16, i1 false)\n",
		},
		{
			name: "loaded from less aligned memory than its type's",
			body: "  %v = load [16 x i32], ptr %p, align 1\n  store [16 x i32] %v, ptr %q, align 4\n",
			want: "  %large.0 = alloca [16 x i32], align 8\n" + address +
				"  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %large.0, ptr align 1 %p, i64 64, i1 false)\n" +
				"  call void @llvm.memcpy.p0.p0.i64(ptr align 4 %q, ptr align 4 %v, i64 64, i1 false)\n",
		},
		{
			name: "indexed by a variable",
			body: load + "  %index = alloca [16 x i8], align 1\n  call void @llvm.lifetime.start.p0(ptr %index)\n" +
				"  store [16 x i8] %v, ptr %index, align 1\n" +
				"  %at = getelementptr inbounds [16 x i8], ptr %index, i32 0, i64 %i\n  %b = load i8, ptr %at, align 1\n" +
				"  call void @llvm.lifetime.end.p0(ptr %index)\n",
			want: "  %v = getelementptr i8, ptr %p, i64 0\n  %index = alloca [16 x i8], align 1\n" +
				"  %at = getelementptr inbounds [16 x i8], ptr %v, i32 0, i64 %i\n  %b = load i8, ptr %at, align 1\n",
		},
		{
			name: "indexed after another block",
			body: load + "  %copy = alloca [16 x i8], align 1\n  store [16 x i8] %v, ptr %copy, align 1\n  br label %x\nx:\n" +
				"  %at = getelementptr inbounds [16 x i8], ptr %copy, i32 0, i64 %i\n  %b = load i8, ptr %at, align 1\n",
			want: "  %v = getelementptr i8, ptr %p, i64 0\n  %copy = alloca [16 x i8], align 1\n" +
				"  call void @llvm.memmove.p0.p0.i64(ptr align 1 %copy, ptr align 1 %v, i64 16, i1 false)\n  br label %x\nx:\n" +
				"  %at = getelementptr inbounds [16 x i8], ptr %copy, i32 0, i64 %i\n  %b = load i8, ptr %at, align 1\n",
		},
		{
			name: "constants stored",
			body: "  store %rec zeroinitializer, ptr %q, align 8\n  store [16 x i8] undef, ptr %q, align 1\n" +
				"  store [9 x i8] c\"tinybpf\\0A\\00\", ptr %q, align 1\n",
			want: "  call void @llvm.memset.p0.i64(ptr align 8 %q, i8 0, i64 32, i1 false)\n" +
				"  store [9 x i8] c\"tinybpf\\0A\\00\", ptr %q, align 1\n",
		},
		{
			name: "parts of a struct",
			body: "  %r = load %rec, ptr %p, align 8\n  %id = extractvalue %rec %r, 0\n  %data = extractvalue %rec %r, 2\n" +
				"  %b = extractvalue [16 x i8] %data, 4\n",
			want: "  %r = getelementptr i8, ptr %p, i64 0\n" +
				"  %large.part.0 = getelementptr inbounds %rec, ptr %r, i32 0, i32 0\n" +
				"  %id = load i32, ptr %large.part.0, align 4\n" +
				"  %data = getelementptr inbounds %rec, ptr %r, i32 0, i32 2\n" +
				"  %large.part.1 = getelementptr inbounds [16 x i8], ptr %data, i32 0, i32 4\n" +
				"  %b = load i8, ptr %large.part.1, align 1\n",
		},
		{
			name: "a struct with padding built from its parts",
			body: "  %a = insertvalue { [16 x i8], i32 } undef, [16 x i8] zeroinitializer, 0\n" +
				"  %b = insertvalue { [16 x i8], i64 } undef, i64 %i, 1\n",
			want: "  %large.0 = alloca { [16 x i8], i32 }, align 8\n  %large.1 = alloca { [16 x i8], i64 }, align 8\n" +
				"  %a = getelementptr i8, ptr %large.0, i64 0\n" +
				"  %large.part.0 = getelementptr inbounds { [16 x i8], i32 }, ptr %large.0, i32 0, i32 0\n" +
				"  call void @llvm.memset.p0.i64(ptr align 1 %large.part.0, i8 0, i64 16, i1 false)\n" +
				"  %b = getelementptr i8, ptr %large.1, i64 0\n" +
				"  %large.part.1 = getelementptr inbounds { [16 x i8], i64 }, ptr %large.1, i32 0, i32 1\n" +
				"  store i64 %i, ptr %large.part.1, align 8\n",
		},
		{
			name: "padding between the parts is set",
			body: "  %a = insertvalue { [17 x i8], i32 } undef, i32 1, 1\n",
			want: "  %large.0 = alloca { [17 x i8], i32 }, align 8\n  %a = getelementptr i8, ptr %large.0, i64 0\n" +
				"  call void @llvm.memset.p0.i64(ptr align 8 %large.0, i8 0, i64 24, i1 false)\n" +
				"  %large.part.0 = getelementptr inbounds { [17 x i8], i32 }, ptr %large.0, i32 0, i32 1\n" +
				"  store i32 1, ptr %large.part.0, align 4\n",
		},
		{
			name: "chosen by a phi and a select",
			body: "  %a = load [16 x i8], ptr %p, align 1\n  br i1 undef, label %x, label %y\nx:\n  br label %y\ny:\n" +
				"  %v = phi [16 x i8] [ %a, %entry ], [ zeroinitializer, %x ]\n" +
				"  %s = select i1 undef, [16 x i8] %v, [16 x i8] %a\n",
			want: "  %large.0 = alloca [16 x i8], align 8\n  %large.1 = alloca [16 x i8], align 8\n" +
				"  %large.2 = alloca [16 x i8], align 8\n  %a = getelementptr i8, ptr %large.0, i64 0\n" + copyIn +
				"  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %large.1, ptr align 1 %a, i64 16, i1 false)\n" +
				"  br i1 undef, label %x, label %y\nx:\n" +
				"  call void @llvm.memset.p0.i64(ptr align 8 %large.1, i8 0, i64 16, i1 false)\n  br label %y\ny:\n" +
				"  %v = phi ptr [ %large.2, %entry ], [ %large.2, %x ]\n" +
				"  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %large.2, ptr align 1 %large.1, i64 16, i1 false)\n" +
				"  %s = select i1 undef, ptr %v, ptr %a\n",
		},
		{
			name: "given to functions, one of which writes memory, and a debug record",
			body: load + "    #dbg_value([16 x i8] %v, !1, !DIExpression(), !2)\n" +
				"  %n = call i64 @only([16 x i8] %v) #1\n  %b = call i8 @reads([16 x i8] %v, i64 %i) #1\n",
			want: slot + address + copyIn + "    #dbg_value(ptr %v, !1, !DIExpression(DW_OP_deref), !2)\n" +
				"  %n = call i64 @only(ptr %v)\n  %b = call i8 @reads(ptr %v, i64 %i)\n",
		},
		{
			name: "given to a function that only reads",
			body: load + "  %n = call i64 @only([16 x i8] %v)\n",
			want: "  %v = getelementptr i8, ptr %p, i64 0\n  %n = call i64 @only(ptr %v)\n",
		},
		{
			name: "returned by a function",
			body: "  %v = call [16 x i8] @get(i64 %i) #1\n  %b = extractvalue [16 x i8] %v, 0\n",
			want: slot + address + "  call void @get(ptr %large.0, i64 %i)\n" +
				"  %large.part.0 = getelementptr inbounds [16 x i8], ptr %v, i32 0, i32 0\n" +
				"  %b = load i8, ptr %large.part.0, align 1\n",
		},
		{
			name: "bools",
			body: "  %b = load i1, ptr %p, align 1\n  store i1 %b, ptr %q, align 1\n  store i1 true, ptr %q, align 1\n",
			want: "  %large.part.0 = load i8, ptr %p, align 1, !range !0\n  %b = trunc nuw i8 %large.part.0 to i1\n" +
				"  %large.part.1 = zext i1 %b to i8\n  store i8 %large.part.1, ptr %q, align 1\n  store i8 1, ptr %q, align 1\n",
		},
		{
			name: "a function that returns one",
			body: "define internal [16 x i8] @get(ptr readonly %p) unnamed_addr #0 alwaysinline {\nentry:\n" + load +
				"  ret [16 x i8] %v\n}\n",
			want: "define internal void @get(ptr %large.result, ptr %p) nounwind alwaysinline {\nentry:\n" +
				"  %v = getelementptr i8, ptr %p, i64 0\n" +
				"  call void @llvm.memmove.p0.p0.i64(ptr align 1 %large.result, ptr align 1 %v, i64 16, i1 false)\n" +
				"  ret void\n}\n",
		},
		{
			name: "a function that takes one",
			body: "define internal i8 @first([16 x i8] %a) memory(none) {\nentry:\n  %b = extractvalue [16 x i8] %a, 0\n" +
				"  ret i8 %b\n}\n",
			want: "define internal i8 @first(ptr %a) nounwind {\nentry:\n" +
				"  %large.part.0 = getelementptr inbounds [16 x i8], ptr %a, i32 0, i32 0\n" +
				"  %b = load i8, ptr %large.part.0, align 1\n  ret i8 %b\n}\n",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				tt.want = tt.body
			}
			run := func(body string, stage func(*ir.Module)) string {
				if !strings.HasPrefix(body, "define ") {
					body = "define i32 @prog(ptr %p, ptr %q, i64 %i) {\nentry:\n" + body + "  ret i32 0\n}\n"
				}
				m, err := ir.Parse("%rec = type { i32, i8, [16 x i8], i64 }\n" + body + callees)
				if err != nil {
					t.Fatal(err)
				}
				stage(m)
				fn, _, _ := strings.Cut(ir.Serialize(m), "\n}\n")
				_, fn, _ = strings.Cut(fn, "define ") // after the declarations
				return fn
			}
			got, want := run(tt.body, largeValuesModule), run(tt.want, func(*ir.Module) {})
			if got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
