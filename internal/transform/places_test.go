package transform

import (
	"fmt"
	"strings"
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
  %n12 = mul i64 %n, 12
  %threes = getelementptr i8, ptr %v, i64 %n12
  %n16 = shl i64 %n, 4
  %n32 = trunc i64 %n16 to i32
  %few = call i32 @llvm.umin.i32(i32 %n32, i32 40)
  %few64 = zext i32 %few to i64
  %lowest = getelementptr i8, ptr %v, i64 %few64
  %wide = shl i64 4, %n
  %shifted = getelementptr i8, ptr %v, i64 %wide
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
		{"%threes", 0, 4},
		{"%lowest", 0, 8},
		{"%shifted", 0, 1},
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

func TestBaseOf(t *testing.T) {
	const body = `@g = global [16 x i8] zeroinitializer
define i32 @prog(ptr %p, i64 %n) {
entry:
  %s = alloca { i64, [4 x i32] }
  %field = getelementptr { i64, [4 x i32] }, ptr %s, i64 0, i32 1
  %last = getelementptr i32, ptr %field, i64 3
  %before = getelementptr i8, ptr %last, i64 -4
  %element = getelementptr i32, ptr %field, i64 %n
  %half = getelementptr i8, ptr %element, i64 2
  ret i32 0
}
`
	tests := []struct {
		ptr, want  string
		wantOffset int
	}{
		{"%s", "%s", 0},
		{"%last", "%s", 20},
		{"%before", "%s", 16},
		{"%element", "%element", 0},
		{"%half", "%element", 2},
		{"%p", "%p", 0},
		{"getelementptr (i8, ptr @g, i64 2)", "@g", 2},
	}
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for _, tt := range tests {
		if got, offset := f.baseOf(tt.ptr); got != tt.want || offset != tt.wantOffset {
			t.Errorf("baseOf(%s) = %s, %d, want %s, %d", tt.ptr, got, offset, tt.want, tt.wantOffset)
		}
	}
}

func TestMultipleOf(t *testing.T) {
	// %off.40 is what a parser has read after 40 fields of 4 bytes, each of which may be missing.
	var fields strings.Builder
	for i := range 40 {
		fmt.Fprintf(&fields, "  br i1 %%c, label %%has.%[1]d, label %%field.%[2]d\nhas.%[1]d:\n"+
			"  %%read.%[1]d = add i64 %%off.%[1]d, 4\n  br label %%field.%[2]d\nfield.%[2]d:\n"+
			"  %%off.%[2]d = phi i64 [ %%off.%[1]d, %%field.%[1]d ], [ %%read.%[1]d, %%has.%[1]d ]\n", i, i+1)
	}
	m := mustParse(t, `define i32 @prog(ptr %p, i64 %n, i1 %c) {
entry:
  %n4 = shl i64 %n, 2
  %n12 = mul i64 %n, 12
  %n64 = shl i64 %n, 6
  %few = call i64 @llvm.umin.i64(i64 %n4, i64 6)
  %loaded = load i64, ptr %p, align 8
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %by2 = phi i64 [ 0, %entry ], [ %next2, %loop ]
  %by4 = phi i64 [ 8, %entry ], [ %next4, %loop ]
  %last = phi i64 [ 0, %entry ], [ %i, %loop ]
  %squared = mul i64 %i, %i
  %squared2 = mul i64 %by2, %by2
  %sum = add i64 %by4, %by4
  %mixed = add i64 %by4, %i
  %next = add i64 %i, 1
  %next2 = add i64 %by2, 2
  %next4 = add i64 %by4, 4
  br i1 %c, label %loop, label %field.0
field.0:
  %off.0 = phi i64 [ 0, %loop ]
`+fields.String()+`  ret i32 0
}
`)
	f := newPlaces(m).of(m.Functions[0])
	tests := []struct {
		v    string
		want int
	}{
		{"0", 8},
		{"6", 2},
		{"7", 1},
		{"16", 8},
		{"%n", 1},
		{"%loaded", 1},
		{"%n4", 4},
		{"%n12", 4},
		{"%n64", 8},
		{"%few", 2},
		{"%i", 1},
		{"%by2", 2},
		{"%by4", 4},
		{"%last", 1},
		{"%squared", 1},
		{"%squared2", 4},
		{"%sum", 4},
		{"%mixed", 1},
		{"%off.40", 4},
	}
	for _, tt := range tests {
		if got := f.multipleOf(tt.v); got != tt.want {
			t.Errorf("multipleOf(%s) = %d, want %d", tt.v, got, tt.want)
		}
	}
}

func TestIsKnown(t *testing.T) {
	const body = `define i32 @prog(i64 %n, i1 %c) {
entry:
  %most = call i64 @llvm.umin.i64(i64 %n, i64 8)
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %j = phi i64 [ %n, %entry ], [ %after, %loop ]
  %opaque = call i64 asm sideeffect "", "=r,0"(i64 %i)
  %next = add i64 %opaque, 1
  %after = add i64 %j, 1
  %four = shl i64 %i, 2
  %low = call i64 @llvm.umin.i64(i64 %four, i64 40)
  %either = select i1 %c, i64 %i, i64 7
  %sum = add i64 %i, %n
  %v = load i64, ptr @g
  %time = call i64 inttoptr (i64 5 to ptr)()
  br i1 %c, label %loop, label %end
end:
  ret i32 0
}
`
	tests := map[string]bool{
		"12": true, "%i": true, "%opaque": true, "%next": true, "%four": true, "%low": true, "%either": true,
		"%n": false, "%most": false, "%j": false, "%sum": false, "%v": false, "%time": false,
	}
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for v, want := range tests {
		if got := f.isKnown(v, make(map[string]bool)); got != want {
			t.Errorf("isKnown(%s) = %v, want %v", v, got, want)
		}
	}
}

func TestMayBeBelow(t *testing.T) {
	const body = `define i32 @prog(i64 %n, i1 %c) {
entry:
  %v = load i64, ptr @g
  %few = load i64, ptr @g, !range !0
  %time = call i64 inttoptr (i64 5 to ptr)()
  %cpu = call range(i64 0, 4) i64 inttoptr (i64 8 to ptr)()
  %least = call i64 @llvm.umin.i64(i64 %v, i64 4)
  %low = and i64 %v, 7
  %high = and i64 %v, 56
  %next = add i64 %low, 1
  %past = add i64 %v, 1
  %sum = add i64 %low, %v
  %bit = zext i1 %c to i64
  %narrow = trunc i64 %v to i32
  %wide = zext i32 %narrow to i64
  %either = select i1 %c, i64 %low, i64 3
  %any = select i1 %c, i64 %v, i64 3
  %half = lshr i64 %v, 1
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %following, %loop ]
  %j = phi i64 [ %v, %entry ], [ 1, %loop ]
  %following = add i64 %i, 1
  br i1 %c, label %loop, label %end
end:
  ret i32 0
}

!0 = !{i64 0, i64 4}
`
	tests := map[string]bool{
		"7": true, "%few": true, "%cpu": true, "%least": true, "%low": true, "%next": true, "%bit": true, "%either": true,
		"%half": true, "%i": true,
		"8": false, "%n": false, "%v": false, "%time": false, "%high": false, "%past": false, "%sum": false, "%wide": false,
		"%any": false, "%j": false,
	}
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for v, want := range tests {
		if got := f.mayBeBelow(v, 8, make(map[string]bool)); got != want {
			t.Errorf("mayBeBelow(%s, 8) = %v, want %v", v, got, want)
		}
	}
}

func TestElementOf(t *testing.T) {
	const body = `@g = global [16 x i8] zeroinitializer
define i32 @prog(ptr %p, i64 %n) {
entry:
  %byte = getelementptr i8, ptr @g, i64 %n
  %later = getelementptr i8, ptr %byte, i64 3
  %three = getelementptr [3 x i32], ptr %p, i64 %n
  %within = getelementptr { i64, [2 x i32] }, ptr %three, i64 0, i32 1
  %fixed = getelementptr i8, ptr %p, i64 8
  %nested = getelementptr { i64, [4 x i64] }, ptr %p, i64 0, i32 1, i64 %n
  ret i32 0
}
`
	tests := []struct {
		ptr    string
		want   element
		wantOK bool
	}{
		{"%byte", element{array: "@g", index: "%n", size: 1}, true},
		{"%later", element{array: "@g", index: "%n", size: 1, after: 3}, true},
		{"%three", element{array: "%p", index: "%n", size: 12}, true},
		{"%within", element{array: "%p", index: "%n", size: 12, after: 8}, true},
		{"%fixed", element{}, false},
		{"%nested", element{}, false},
		{"@g", element{}, false},
	}
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for _, tt := range tests {
		if got, ok := f.elementOf(tt.ptr); got != tt.want || ok != tt.wantOK {
			t.Errorf("elementOf(%s) = %+v, %v, want %+v, %v", tt.ptr, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestIsKnownElement(t *testing.T) {
	const body = `define i32 @prog(ptr %p, i64 %n, i1 %c) {
entry:
  %first = getelementptr i8, ptr %p, i64 8
  %any = getelementptr i32, ptr %p, i64 %n
  %after = getelementptr i8, ptr %any, i64 4
  %second = getelementptr [4 x [4 x i32]], ptr %p, i64 0, i64 1, i64 2
  %inner = getelementptr [4 x [4 x i32]], ptr %p, i64 0, i64 %n, i64 2
  %either = select i1 %c, ptr %first, ptr %any
  %fixed = select i1 %c, ptr %first, ptr %second
  %slice = insertvalue { ptr, i64 } undef, ptr %any, 0
  %start = extractvalue { ptr, i64 } %slice, 0
  %whole = insertvalue { ptr, i64 } undef, ptr %p, 0
  %start.whole = extractvalue { ptr, i64 } %whole, 0
  br label %loop
loop:
  %i = phi i64 [ 0, %entry ], [ %next, %loop ]
  %next = add i64 %i, 1
  %each = getelementptr [4 x i32], ptr %p, i64 %i
  %nested = getelementptr i32, ptr %each, i64 %n
  %later = getelementptr i32, ptr %any, i64 %i
  %step = phi ptr [ %p, %entry ], [ %step.next, %loop ]
  %step.next = getelementptr i32, ptr %step, i64 1
  %jump = phi ptr [ %p, %entry ], [ %jump.next, %loop ]
  %jump.next = getelementptr i32, ptr %jump, i64 %n
  br label %loop
}
`
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for ptr, want := range map[string]bool{
		"%p": true, "%first": true, "%each": true, "%any": false, "%after": false, "%nested": false, "%later": false,
		"%second": true, "%inner": false, "%either": false, "%fixed": true, "%start": false, "%start.whole": true, "%step": true,
		"%jump": false,
	} {
		if got := f.isKnownElement(ptr, make(map[string]bool)); got != want {
			t.Errorf("isKnownElement(%s) = %v, want %v", ptr, got, want)
		}
	}
}

func TestLengthLeft(t *testing.T) {
	const body = `define i32 @prog(i64 %n, i64 %i) {
entry:
  %left = sub nuw i64 64, %n
  %wraps = sub i64 64, %n
  %lowest = call i64 @llvm.umin.i64(i64 %left, i64 %i)
  %clamped = call i64 asm "if $0 <= $2 goto +1\0A$0 = $2", "=r,0,i"(i64 %left, i64 20)
  %highest = call i64 @llvm.umax.i64(i64 %left, i64 %i)
  %words = shl nuw nsw i64 %lowest, 3
  %threes = mul nuw i64 %left, 12
  %next = add nuw i64 %n, 1
  %or = or disjoint i64 %n, 4
  %past = add i64 %n, 1
  %less = sub nuw i64 64, %next
  ret i32 0
}
`
	tests := []struct {
		size, index string
		element     int
		want        int
	}{
		{"%left", "%n", 1, 64},
		{"%left", "%i", 1, 0},
		{"%left", "%n", 8, 0},
		{"%wraps", "%n", 1, 0},
		{"%lowest", "%n", 1, 64},
		{"%clamped", "%n", 1, 64},
		{"%highest", "%n", 1, 0},
		{"%words", "%n", 8, 64},
		{"%words", "%n", 1, 0},
		{"%threes", "%n", 12, 64},
		{"%left", "%next", 1, 65},
		{"%left", "%or", 1, 68},
		{"%left", "%past", 1, 0},
		{"%less", "%n", 1, 63},
		{"%less", "%next", 1, 64},
		{"%n", "%n", 1, 0},
		{"8", "%n", 1, 0},
	}
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for _, tt := range tests {
		if got := f.lengthLeft(tt.size, tt.index, tt.element); got != tt.want {
			t.Errorf("lengthLeft(%s, %s, %d) = %d, want %d", tt.size, tt.index, tt.element, got, tt.want)
		}
	}
}

func TestVariableSize(t *testing.T) {
	const body = `@g = global [16 x i8] zeroinitializer
define i32 @prog(ptr %p, i64 %n) {
entry:
  %s = alloca { i64, i32 }
  %many = alloca i8, i64 %n
  ret i32 0
}
`
	m := mustParse(t, body)
	f := newPlaces(m).of(m.Functions[0])
	for v, want := range map[string]int{"@g": 16, "%s": 16, "%many": 0, "%p": 0} {
		if got := f.variableSize(v); got != want {
			t.Errorf("variableSize(%s) = %d, want %d", v, got, want)
		}
	}
}
