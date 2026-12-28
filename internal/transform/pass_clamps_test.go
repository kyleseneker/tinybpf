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
		{
			name: "a remainder that is an index",
			body: `entry:
  %0 = urem i64 %n, 10, !dbg !5
  %1 = getelementptr i8, ptr @digits, i64 %0
  ret i64 0`,
			want: `entry:
  %clamp.0.of = urem i64 %n, 10, !dbg !5
  %0 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.of, i64 9), !dbg !5
  %1 = getelementptr i8, ptr @digits, i64 %0
  ret i64 0`,
		},
		{
			name: "a signed remainder that an index is computed from, on both sides",
			body: `entry:
  %0 = srem i32 %w, 10
  %1 = add i32 %0, 9
  %2 = zext i32 %1 to i64
  %3 = getelementptr i8, ptr @digits, i64 %2
  ret i64 0`,
			want: `entry:
  %clamp.0.of = srem i32 %w, 10
  %clamp.0.in = sext i32 %clamp.0.of to i64
  %clamp.0.smin = call i64 asm "if $0 s<= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.in, i64 9)
  %clamp.0.out = call i64 asm "if $0 s>= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.smin, i64 -9)
  %0 = trunc nsw i64 %clamp.0.out to i32
  %1 = add i32 %0, 9
  %2 = zext i32 %1 to i64
  %3 = getelementptr i8, ptr @digits, i64 %2
  ret i64 0`,
		},
		{
			name: "a remainder that is an argument, of a quotient that no address needs the bounds of",
			body: `entry:
  %0 = udiv i64 %n, 10000000000
  %1 = urem i64 %0, 10
  %2 = call i64 inttoptr (i64 6 to ptr)(ptr @digits, i64 %1)
  ret i64 0`,
			want: `entry:
  %0 = udiv i64 %n, 10000000000
  %clamp.0.of = urem i64 %0, 10
  %1 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.of, i64 9)
  %2 = call i64 inttoptr (i64 6 to ptr)(ptr @digits, i64 %1)
  ret i64 0`,
		},
		{
			name: "a remainder that a loop runs to",
			body: `entry:
  %0 = urem i64 %n, 10` + loop + `  %more = icmp ne i64 %next, %0
  br i1 %more, label %loop, label %exit
exit:
  ret i64 0`,
			want: `entry:
  %clamp.0.of = urem i64 %n, 10
  %0 = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %clamp.0.of, i64 9)` + loop + `  %more = icmp ne i64 %next, %0
  br i1 %more, label %loop, label %exit
exit:
  ret i64 0`,
		},
		{
			name: "a remainder that is compared and returned is left",
			body: `entry:
  %0 = urem i64 %n, 10
  %1 = icmp eq i64 %0, 0
  %2 = select i1 %1, i64 %m, i64 %0
  ret i64 %2`,
		},
		{
			name: "a quotient higher than any offset is left",
			body: `entry:
  %0 = udiv i64 %n, 1000
  %1 = getelementptr i8, ptr @digits, i64 %0
  ret i64 0`,
		},
		{
			name: "an index that is a constant less a value",
			body: `entry:
  %0 = and i64 %n, 63
  %1 = sub i64 63, %0, !dbg !5
  %2 = getelementptr i8, ptr @digits, i64 %1
  ret i64 0`,
			want: `entry:
  %0 = and i64 %n, 63
  %1 = call i64 asm "$0 -= $2", "=r,0,r"(i64 63, i64 %0), !dbg !5
  %2 = getelementptr i8, ptr @digits, i64 %1
  ret i64 0`,
		},
		{
			name: "a narrower index that is a constant less a value",
			body: `entry:
  %0 = and i32 %w, 63
  %1 = sub nuw i32 63, %0
  %2 = zext i32 %1 to i64
  %3 = getelementptr i8, ptr @digits, i64 %2
  ret i64 0`,
			want: `entry:
  %0 = and i32 %w, 63
  %1 = sub nuw i32 63, %0
  %less.0 = zext i32 %0 to i64
  %2 = call i64 asm "$0 -= $2", "=r,0,r"(i64 63, i64 %less.0)
  %3 = getelementptr i8, ptr @digits, i64 %2
  ret i64 0`,
		},
		{
			name: "a narrower one whose constant is a negative number",
			body: `entry:
  %0 = trunc i64 %n to i8
  %1 = sub nuw i8 -127, %0
  %2 = zext i8 %1 to i64
  %3 = getelementptr i8, ptr @digits, i64 %2
  ret i64 0`,
			want: `entry:
  %0 = trunc i64 %n to i8
  %1 = sub nuw i8 -127, %0
  %less.0 = zext i8 %0 to i64
  %2 = call i64 asm "$0 -= $2", "=r,0,r"(i64 129, i64 %less.0)
  %3 = getelementptr i8, ptr @digits, i64 %2
  ret i64 0`,
		},
		{
			name: "a narrower one that may wrap is left",
			body: `entry:
  %0 = sub i32 63, %w
  %1 = zext i32 %0 to i64
  %2 = getelementptr i8, ptr @digits, i64 %1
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
