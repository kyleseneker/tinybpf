package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteCase is a function's body, and the one that a rewrite of it leaves, or "" if it leaves body.
type rewriteCase struct{ name, body, want string }

// testRewrite checks what rewrite makes of the body of each of tests.
func testRewrite(t *testing.T, tests []rewriteCase, rewrite func(*ir.Function)) {
	t.Helper()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.want == "" {
				tt.want = tt.body
			}
			got := mustParse(t, "define i32 @prog(i8 %b, i16 %s, i32 %w) {\n"+tt.body+"\n}\n")
			rewrite(got.Functions[0])
			want := mustParse(t, "define i32 @prog(i8 %b, i16 %s, i32 %w) {\n"+tt.want+"\n}\n")
			if got, want := ir.Serialize(got), ir.Serialize(want); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestRestoreComparisons(t *testing.T) {
	testRewrite(t, []rewriteCase{
		{
			name: "comparisons",
			body: `entry:
  %0 = tail call i1 @llvm.bpf.compare.i8.i8(i32 36, i8 %b, i8 64), !dbg !5
  %1 = call i1 @llvm.bpf.compare.i32.i32(i32 41, i32 %w, i32 -1)
  ret i32 0`,
			want: `entry:
  %0 = icmp ult i8 %b, 64, !dbg !5
  %1 = icmp sle i32 %w, -1
  ret i32 0`,
		},
		{
			name: "an unknown predicate is left",
			body: `entry:
  %0 = call i1 @llvm.bpf.compare.i8.i8(i32 42, i8 %b, i8 64)
  ret i32 0`,
		},
	}, restoreComparisons)
}

func TestRestoreNarrow(t *testing.T) {
	testRewrite(t, []rewriteCase{
		{
			name: "a mask of a truncated value",
			body: `entry:
  %0 = mul i32 %w, 3, !dbg !5
  %1 = add i32 %0, 1
  %2 = trunc i32 %0 to i8
  %3 = icmp ult i8 %2, 64
  br i1 %3, label %yes, label %no
yes:
  %4 = and i32 %0, 255, !dbg !6
  call void @use(i32 %4)
  br label %no
no:
  ret i32 0`,
			want: `entry:
  %0 = mul i32 %w, 3, !dbg !5
  %low.0 = trunc i32 %0 to i8, !dbg !5
  %1 = add i32 %0, 1
  %2 = trunc i32 %0 to i8
  %3 = icmp ult i8 %low.0, 64
  br i1 %3, label %yes, label %no
yes:
  %4 = zext i8 %low.0 to i32, !dbg !6
  call void @use(i32 %4)
  br label %no
no:
  ret i32 0`,
		},
		{
			name: "a mask of other bits",
			body: `entry:
  %0 = trunc i32 %w to i8
  %1 = and i32 %w, 65535
  %2 = and i32 %w, 63
  ret i32 0`,
		},
		{
			name: "a mask of a value that is not truncated",
			body: `entry:
  %0 = and i32 %w, 255
  ret i32 0`,
		},
	}, restoreNarrow)
}

func TestWidenNarrow(t *testing.T) {
	testRewrite(t, []rewriteCase{
		{
			name: "a sum that is an index",
			body: `entry:
  %0 = add i16 %s, 2, !dbg !5
  %1 = icmp ult i16 %0, -32768, !dbg !6
  %2 = zext nneg i16 %0 to i64
  call void @use(i64 %2)
  ret i32 0`,
			want: `entry:
  %0 = add i16 %s, 2, !dbg !5
  %narrow.0.in = zext i16 %0 to i64, !dbg !5
  %narrow.0.wide = call i64 asm "", "=r,0"(i64 %narrow.0.in), !dbg !5
  %narrow.0 = trunc nuw i64 %narrow.0.wide to i16, !dbg !5
  %1 = icmp ult i64 %narrow.0.wide, 32768, !dbg !6
  %2 = zext nneg i16 %narrow.0 to i64
  call void @use(i64 %2)
  ret i32 0`,
		},
		{
			name: "a parameter that is a signed number, and an unsigned comparison of it",
			body: `entry:
  %0 = icmp sgt i8 %b, -4
  %1 = icmp eq i8 %b, -1
  %2 = icmp ult i8 %b, 64
  %3 = sext i8 %b to i64
  call void @use(i64 %3)
  ret i32 0`,
			want: `entry:
  %narrow.0.in = sext i8 %b to i64
  %narrow.0.wide = call i64 asm "", "=r,0"(i64 %narrow.0.in)
  %narrow.0 = trunc nsw i64 %narrow.0.wide to i8
  %0 = icmp sgt i64 %narrow.0.wide, -4
  %1 = icmp eq i64 %narrow.0.wide, -1
  %2 = icmp ult i8 %narrow.0, 64
  %3 = sext i8 %narrow.0 to i64
  call void @use(i64 %3)
  ret i32 0`,
		},
		{
			name: "a phi, which another follows and a loop feeds",
			body: `entry:
  br label %loop
loop:
  %0 = phi i8 [ 0, %entry ], [ %3, %loop ]
  %1 = phi i8 [ 0, %entry ], [ %0, %loop ]
  %2 = icmp ugt i8 %0, 9
  %3 = add i8 %0, 1
  br i1 %2, label %exit, label %loop
exit:
  ret i32 0`,
			want: `entry:
  br label %loop
loop:
  %0 = phi i8 [ 0, %entry ], [ %3, %loop ]
  %1 = phi i8 [ 0, %entry ], [ %narrow.0, %loop ]
  %narrow.0.in = zext i8 %0 to i64
  %narrow.0.wide = call i64 asm "", "=r,0"(i64 %narrow.0.in)
  %narrow.0 = trunc nuw i64 %narrow.0.wide to i8
  %2 = icmp ugt i64 %narrow.0.wide, 9
  %3 = add i8 %narrow.0, 1
  br i1 %2, label %exit, label %loop
exit:
  ret i32 0`,
		},
		{
			name: "values that need none: loaded, only compared, compared for equality or with a variable, and of 32 bits",
			body: `entry:
  %0 = load i8, ptr @g, align 1
  %1 = icmp ult i8 %0, 64
  %2 = add i16 %s, 2
  %3 = icmp ult i16 %2, 64
  %4 = icmp eq i8 %b, 9
  %5 = icmp ult i8 %b, %0
  %6 = icmp ult i32 %w, 64
  call void @use(i8 %0, i8 %b, i32 %w)
  ret i32 0`,
		},
	}, widenNarrow)
}
