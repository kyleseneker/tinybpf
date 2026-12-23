package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestClampsModule(t *testing.T) {
	const loop = `
  br i1 %a, label %loop, label %exit
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %next = add i64 %i, 1
`
	tests := []struct {
		name string
		body string
		want string // the body the stage leaves, or "" if it leaves body
	}{
		{
			name: "a 64-bit min",
			body: `entry:
  %0 = call i64 @llvm.umin.i64(i64 %n, i64 64), !dbg !5
  ret i64 %0`,
			want: `entry:
  %0 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %n, i64 64), !dbg !5
  ret i64 %0`,
		},
		{
			name: "a narrower min is compared as 64 bits",
			body: `entry:
  %0 = tail call i32 @llvm.umin.i32(i32 %w, i32 64), !dbg !5
  %1 = zext i32 %0 to i64
  ret i64 %1`,
			want: `entry:
  %clamp.0.in = zext i32 %w to i64, !dbg !5
  %clamp.0.out = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.in, i64 64), !dbg !5
  %0 = trunc nuw i64 %clamp.0.out to i32, !dbg !5
  %1 = zext i32 %0 to i64
  ret i64 %1`,
		},
		{
			name: "a signed range",
			body: `entry:
  %0 = call i32 @llvm.smin.i32(i32 %w, i32 64)
  %1 = call i32 @llvm.smax.i32(i32 %0, i32 -8)
  %2 = sext i32 %1 to i64
  ret i64 %2`,
			want: `entry:
  %clamp.0.in = sext i32 %w to i64
  %clamp.0.out = call i64 asm "if $0 s<= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.in, i64 64)
  %0 = trunc nsw i64 %clamp.0.out to i32
  %clamp.1.in = sext i32 %0 to i64
  %clamp.1.out = call i64 asm "if $0 s>= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.1.in, i64 -8)
  %1 = trunc nsw i64 %clamp.1.out to i32
  %2 = sext i32 %1 to i64
  ret i64 %2`,
		},
		{
			name: "a max of a constant that is no immediate",
			body: `entry:
  %0 = call i64 @llvm.umax.i64(i64 %n, i64 4294967295)
  ret i64 %0`,
			want: `entry:
  %0 = call i64 asm "if $0 >= $2 goto +1\0A$0 = $2", "=r,0,r"(i64 %n, i64 4294967295)
  ret i64 %0`,
		},
		{
			name: "a min of variables, one of which has a limit, is limited after it",
			body: `entry:
  %0 = call i64 @llvm.umin.i64(i64 %n, i64 64)
  %1 = call i64 @llvm.umin.i64(i64 %0, i64 %m)
  ret i64 %1`,
			want: `entry:
  %0 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %n, i64 64)
  %clamp.1.of = call i64 @llvm.umin.i64(i64 %0, i64 %m)
  %1 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.1.of, i64 64)
  ret i64 %1`,
		},
		{
			name: "a min of variables is left",
			body: `entry:
  %0 = call i64 @llvm.umin.i64(i64 %n, i64 %m)
  ret i64 %0`,
		},
		{
			name: "a loop's comparison keeps the min that llc splits, and other uses get the clamp",
			body: `entry:
  %0 = call i64 @llvm.umin.i64(i64 %n, i64 64)` + loop + `  %more = icmp ult i64 %next, %0
  br i1 %more, label %loop, label %exit
exit:
  ret i64 %0`,
			want: `entry:
  %0 = call i64 @llvm.umin.i64(i64 %n, i64 64)
  %clamp.0 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %n, i64 64)` + loop + `  %more = icmp ult i64 %next, %0
  br i1 %more, label %loop, label %exit
exit:
  ret i64 %clamp.0`,
		},
		{
			name: "a loop's comparison with an extended min keeps it, and the extension's other uses get their own",
			body: `entry:
  %0 = call i32 @llvm.umin.i32(i32 %w, i32 64)
  %1 = zext i32 %0 to i64` + loop + `  %more = icmp ult i64 %next, %1
  br i1 %more, label %loop, label %exit
exit:
  ret i64 %1`,
			want: `entry:
  %0 = call i32 @llvm.umin.i32(i32 %w, i32 64)
  %clamp.0.in = zext i32 %w to i64
  %clamp.0.out = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.in, i64 64)
  %clamp.0 = trunc nuw i64 %clamp.0.out to i32
  %1 = zext i32 %0 to i64
  %clamp.0.ext.0 = zext i32 %clamp.0 to i64` + loop + `  %more = icmp ult i64 %next, %1
  br i1 %more, label %loop, label %exit
exit:
  ret i64 %clamp.0.ext.0`,
		},
		{
			name: "a loop's comparison for equality, which llc does not split, gets the clamp",
			body: `entry:
  %0 = call i64 @llvm.umin.i64(i64 %n, i64 64)` + loop + `  %more = icmp ne i64 %next, %0
  br i1 %more, label %loop, label %exit
exit:
  ret i64 0`,
			want: `entry:
  %0 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %n, i64 64)` + loop + `  %more = icmp ne i64 %next, %0
  br i1 %more, label %loop, label %exit
exit:
  ret i64 0`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			module := func(body string) *ir.Module {
				m, err := ir.Parse("define i64 @prog(i64 %n, i64 %m, i32 %w, i1 %a) section \"xdp\" {\n" + body + "\n}\n")
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			if tt.want == "" {
				tt.want = tt.body
			}
			m := module(tt.body)
			clampsModule(m)
			if got, want := ir.Serialize(m), ir.Serialize(module(tt.want)); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestLimitOf(t *testing.T) {
	tests := []struct {
		name   string
		op     string
		body   string // which defines %v, unless it is the limit
		value  ir.Operand
		want   int64
		wantOK bool
	}{
		{name: "constant", op: "smin", value: ir.Operand{Type: "i32", Value: "-1"}, want: -1, wantOK: true},
		{name: "unsigned constant", op: "umin", value: ir.Operand{Type: "i32", Value: "-1"}, want: 1<<32 - 1, wantOK: true},
		{name: "argument", op: "umin", value: ir.Operand{Type: "i64", Value: "%n"}},
		{
			name: "the smaller limit of a min of two", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 32, wantOK: true,
			body: "  %a = call i64 @llvm.umin.i64(i64 %n, i64 64)\n  %b = call i64 @llvm.umin.i64(i64 %m, i64 32)\n" +
				"  %v = call i64 @llvm.umin.i64(i64 %a, i64 %b)",
		},
		{
			name: "the larger limit of a max of two", op: "smax", value: ir.Operand{Type: "i64", Value: "%v"}, want: 1, wantOK: true,
			body: "  %a = call i64 @llvm.smax.i64(i64 %n, i64 1)\n  %b = call i64 @llvm.smax.i64(i64 %m, i64 -1)\n" +
				"  %v = call i64 @llvm.smax.i64(i64 %a, i64 %b)",
		},
		{
			name: "a max does not limit a min", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %v = call i64 @llvm.umax.i64(i64 %n, i64 64)",
		},
		{
			name: "an extended min", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 64, wantOK: true,
			body: "  %a = call i32 @llvm.umin.i32(i32 %w, i32 64)\n  %v = zext i32 %a to i64",
		},
		{
			name: "a sign extension of an unsigned min", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %a = call i32 @llvm.umin.i32(i32 %w, i32 64)\n  %v = sext i32 %a to i64",
		},
		{
			name: "a truncated min that fits", op: "umin", value: ir.Operand{Type: "i32", Value: "%v"}, want: 64, wantOK: true,
			body: "  %a = call i64 @llvm.umin.i64(i64 %n, i64 64)\n  %v = trunc i64 %a to i32",
		},
		{
			name: "a truncated min that does not fit", op: "umin", value: ir.Operand{Type: "i8", Value: "%v"},
			body: "  %a = call i64 @llvm.umin.i64(i64 %n, i64 256)\n  %v = trunc i64 %a to i8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @prog(i64 %n, i64 %m, i32 %w) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			got, ok := limitOf(tt.op, tt.value, ssaDefs(m.Functions[0]))
			if ok != tt.wantOK || ok && got != tt.want {
				t.Errorf("limitOf() = %d, %v, want %d, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
