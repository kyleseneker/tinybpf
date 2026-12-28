package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

func TestRangeChecksModule(t *testing.T) {
	const blocks = `
yes:
  call void @use(i32 %n)
  br label %no
no:
  ret i32 0`
	tests := []struct {
		name string
		body string
		want string // the body the stage leaves, or "" if it leaves body
	}{
		{
			name: "a value inside a range",
			body: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57, !dbg !5
  br i1 %in, label %yes, label %no` + blocks,
			want: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57, !dbg !5
  %range.0.low = icmp uge i32 %n, 8, !dbg !5
  %range.0.high = icmp ule i32 %n, 64, !dbg !5
  %range.0 = and i1 %range.0.low, %range.0.high, !dbg !5
  br i1 %range.0, label %yes, label %no` + blocks,
		},
		{
			name: "a value outside a range, in the condition of a branch in another block",
			body: `entry:
  %t = add i32 %n, -65
  %out = icmp ult i32 %t, -64
  br label %next
next:
  %either = select i1 %a, i1 true, i1 %out
  %any = or i1 %either, %a
  br i1 %any, label %no, label %yes` + blocks,
			want: `entry:
  %t = add i32 %n, -65
  %out = icmp ult i32 %t, -64
  br label %next
next:
  %range.0.low = icmp ult i32 %n, 1
  %range.0.high = icmp ugt i32 %n, 64
  %range.0 = or i1 %range.0.low, %range.0.high
  %either = select i1 %a, i1 true, i1 %range.0
  %any = or i1 %either, %a
  br i1 %any, label %no, label %yes` + blocks,
		},
		{
			name: "the comparison of an offset the program uses too stays",
			body: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57
  %both = select i1 %a, i1 %in, i1 false
  br i1 %both, label %yes, label %no
yes:
  call void @use(i32 %n)
  call void @use(i32 %t)
  br label %no
no:
  ret i32 0`,
			want: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57
  %range.0.low = icmp uge i32 %n, 8
  %range.0.high = icmp ule i32 %n, 64
  %range.0 = and i1 %range.0.low, %range.0.high
  %range.0.both = and i1 %in, %range.0
  %both = select i1 %a, i1 %range.0.both, i1 false
  br i1 %both, label %yes, label %no
yes:
  call void @use(i32 %n)
  call void @use(i32 %t)
  br label %no
no:
  ret i32 0`,
		},
		{
			name: "a value in a range that ends at multiples of its size",
			body: `entry:
  %t = and i32 %n, -8
  %in = icmp eq i32 %t, 8
  br i1 %in, label %yes, label %no` + blocks,
			want: `entry:
  %t = and i32 %n, -8
  %in = icmp eq i32 %t, 8
  %range.0.low = icmp uge i32 %n, 8
  %range.0.high = icmp ule i32 %n, 15
  %range.0 = and i1 %range.0.low, %range.0.high
  br i1 %range.0, label %yes, label %no` + blocks,
		},
		{
			name: "a sum in such a range, with another sum of the same value",
			body: `entry:
  %m = add i32 %n, 5
  %t = and i32 %m, -8
  %out = icmp ne i32 %t, 8
  br i1 %out, label %no, label %yes` + blocks,
			want: `entry:
  %m = add i32 %n, 5
  %t = and i32 %m, -8
  %out = icmp ne i32 %t, 8
  %range.0.low = icmp ult i32 %n, 3
  %range.0.high = icmp ugt i32 %n, 10
  %range.0 = or i1 %range.0.low, %range.0.high
  br i1 %range.0, label %no, label %yes` + blocks,
		},
		{
			name: "a sum in such a range, of a value used for nothing else",
			body: `entry:
  %m = add i32 %n, 5
  %t = and i32 %m, -8
  %in = icmp eq i32 %t, 8
  br i1 %in, label %yes, label %no
yes:
  call void @use(i32 %m)
  br label %no
no:
  ret i32 0`,
			want: `entry:
  %m = add i32 %n, 5
  %t = and i32 %m, -8
  %in = icmp eq i32 %t, 8
  %range.0.low = icmp uge i32 %m, 8
  %range.0.high = icmp ule i32 %m, 15
  %range.0 = and i1 %range.0.low, %range.0.high
  br i1 %range.0, label %yes, label %no
yes:
  call void @use(i32 %m)
  br label %no
no:
  ret i32 0`,
		},
		{
			name: "a comparison that several branches use, and that is a number too",
			body: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57
  %bit = zext i1 %in to i32
  call void @use(i32 %bit)
  br i1 %in, label %next, label %no
next:
  %both = select i1 %in, i1 %a, i1 false
  br i1 %both, label %yes, label %no` + blocks,
			want: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57
  %bit = zext i1 %in to i32
  call void @use(i32 %bit)
  %range.0.low = icmp uge i32 %n, 8
  %range.0.high = icmp ule i32 %n, 64
  %range.0 = and i1 %range.0.low, %range.0.high
  br i1 %range.0, label %next, label %no
next:
  %range.1.low = icmp uge i32 %n, 8
  %range.1.high = icmp ule i32 %n, 64
  %range.1 = and i1 %range.1.low, %range.1.high
  %both = select i1 %range.1, i1 %a, i1 false
  br i1 %both, label %yes, label %no` + blocks,
		},
		{
			name: "a value used only through its offset is left",
			body: `entry:
  %t = add i32 %n, -8
    #dbg_value(i32 %n, !6, !DIExpression(), !5)
  %in = icmp ult i32 %t, 57
  br i1 %in, label %yes, label %no
yes:
  call void @use(i32 %t)
  br label %no
no:
  ret i32 0`,
		},
		{
			name: "a condition that is a number is left",
			body: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57
  %bit = zext i1 %in to i32
  call void @use(i32 %bit)
  br label %yes` + blocks,
		},
		{
			name: "a range joined by the other operation, which llc would not branch on, is left",
			body: `entry:
  %t = add i32 %n, -8
  %in = icmp ult i32 %t, 57
  %either = select i1 %a, i1 true, i1 %in
  br i1 %either, label %yes, label %no` + blocks,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			module := func(body string) *ir.Module {
				m, err := ir.Parse("define i32 @prog(i32 %n, i1 %a) section \"xdp\" {\n" + body + "\n}\n\ndeclare void @use(i32)\n")
				if err != nil {
					t.Fatal(err)
				}
				return m
			}
			if tt.want == "" {
				tt.want = tt.body
			}
			m := module(tt.body)
			rangeChecksModule(m)
			if got, want := ir.Serialize(m), ir.Serialize(module(tt.want)); got != want {
				t.Errorf("got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}

func TestRangeCheckOf(t *testing.T) {
	check := func(typ string, low, high int64, signed, outside bool) *rangeCheck {
		return &rangeCheck{value: "%n", typ: typ, compared: "%t", low: low, high: high, signed: signed, outside: outside}
	}
	tests := []struct {
		name string
		sum  string
		cond string
		want *rangeCheck
	}{
		{"8 to 64", "add i32 %n, -8", "icmp ult i32 %t, 57", check("i32", 8, 64, false, false)},
		{"not 8 to 64", "add i32 %n, -8", "icmp ugt i32 %t, 56", check("i32", 8, 64, false, true)},
		{"1 to 64, as the rest", "add i32 %n, -65", "icmp ult i32 %t, -64", check("i32", 1, 64, false, true)},
		{"1 to 64 of 64 bits, as the rest", "add i64 %n, -65", "icmp ult i64 %t, -64", check("i64", 1, 64, false, true)},
		{"-4 to 4", "add nsw i64 %n, 4", "icmp ult i64 %t, 9", check("i64", -4, 4, true, false)},
		{"-4 to 4, as the rest", "add i64 %n, -5", "icmp ult i64 %t, -9", check("i64", -4, 4, true, true)},
		{"200 to 210 of a byte", "add i8 %n, 56", "icmp ult i8 %t, 11", check("i8", -56, -46, false, false)},
		{"120 to 130 of a byte", "add i8 %n, -120", "icmp ult i8 %t, 11", check("i8", 120, -126, false, false)},
		{"8 to 15, as a multiple of 8", "and i32 %n, -8", "icmp eq i32 %t, 8", check("i32", 8, 15, false, false)},
		{"not 16 to 31, as a multiple of 16", "and i64 %n, -16", "icmp ne i64 %t, 16", check("i64", 16, 31, false, true)},
		{"-8 to -1, as a multiple of 8", "and i16 %n, -8", "icmp eq i16 %t, -8", check("i16", -8, -1, false, false)},
		{"no multiple of 8", "and i32 %n, -8", "icmp eq i32 %t, 9", nil},
		{"a comparison of multiples", "and i32 %n, -8", "icmp ult i32 %t, 16", nil},
		{"a mask of other bits", "and i32 %n, -7", "icmp eq i32 %t, 8", nil},
		{"a mask of low bits", "and i32 %n, 7", "icmp eq i32 %t, 0", nil},
		{"another predicate", "add i32 %n, -8", "icmp slt i32 %t, 57", nil},
		{"a variable limit", "add i32 %n, -8", "icmp ult i32 %t, %n", nil},
		{"a variable offset", "add i32 %n, %n", "icmp ult i32 %t, 57", nil},
		{"another operation", "xor i32 %n, -8", "icmp ult i32 %t, 57", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn := mustParse(t, "define void @f() {\n  %t = "+tt.sum+"\n  %c = "+tt.cond+"\n  ret void\n}\n").Functions[0]
			got := rangeCheckOf(fn, fn.Blocks[0].Instructions[1], ssaDefs(fn))
			if (got == nil) != (tt.want == nil) || got != nil && *got != *tt.want {
				t.Errorf("rangeCheckOf() = %+v, want %+v", got, tt.want)
			}
		})
	}
}
