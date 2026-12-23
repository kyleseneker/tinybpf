package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestAlignAt(t *testing.T) {
	const body = `@bytes = global [16 x i8] zeroinitializer, align 1
@mac = global [6 x i8] zeroinitializer, align 1
@text = constant [16 x i8] c"0123456789abcdef", align 1
@extern = external global [16 x i8], align 1
define i32 @prog(ptr %p, i64 %n, i1 %c) {
entry:
  %s = alloca [64 x i8], align 1
  %v = call ptr inttoptr (i64 1 to ptr)(ptr @m, ptr %p)
  %time = call ptr inttoptr (i64 5 to ptr)()
  %v4 = getelementptr i8, ptr %v, i64 4
  %vn = getelementptr i8, ptr %v, i64 %n
  %words = getelementptr i64, ptr %v, i64 %n
  %halves = getelementptr [6 x i8], ptr %v4, i64 %n
  %field = getelementptr { i64, [4 x i64] }, ptr %v, i64 0, i32 1, i64 %n
  %either = select i1 %c, ptr %v4, ptr %s
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %step = phi ptr [ %v, %entry ], [ %more, %loop ]
  %at = getelementptr i8, ptr %v, i64 %i
  %next = add i64 %i, 4
  %more = getelementptr i8, ptr %step, i64 8
  br i1 %c, label %loop, label %end
end:
  ret i32 0
}
`
	tests := []struct {
		ptr  string
		at   int
		want int
	}{
		{"%v", 0, 8},
		{"%v", 6, 2},
		{"%v", 7, 1},
		{"%v4", 0, 4},
		{"%v4", 4, 8},
		{"%s", 0, 8},
		{"%p", 0, 1},
		{"align 4 %p", 0, 4},
		{"align 4 %p", 2, 2},
		{"%time", 0, 1},
		{"@bytes", 0, 8},
		{"@mac", 0, 4},
		{"@text", 0, 1},
		{"@extern", 0, 1},
		{"getelementptr (i8, ptr @bytes, i64 2)", 0, 2},
		{"%either", 0, 4},
		{"%vn", 0, 1},
		{"%words", 0, 8},
		{"%words", 4, 4},
		{"%halves", 0, 2},
		{"%field", 0, 1},
		{"%at", 0, 4},
		{"%step", 0, 1},
	}
	for _, tt := range tests {
		t.Run(tt.ptr, func(t *testing.T) {
			m, err := ir.Parse(body)
			if err != nil {
				t.Fatal(err)
			}
			a := newPlaces(m).of(m.Functions[0]).address(ir.ParseOperand("ptr " + tt.ptr))
			if got := a.alignAt(tt.at); got != tt.want {
				t.Errorf("alignAt(%d) = %d, want %d", tt.at, got, tt.want)
			}
		})
	}
}
