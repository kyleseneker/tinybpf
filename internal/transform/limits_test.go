package transform

import (
	"testing"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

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
		{
			name: "a value and a constant", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 63, wantOK: true,
			body: "  %v = and i64 %n, 63",
		},
		{
			name: "a sum with a constant", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 64, wantOK: true,
			body: "  %a = and i64 %n, 63\n" +
				"  %v = add nuw i64 %a, 1",
		},
		{
			name: "a sum that may wrap", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %a = and i64 %n, 63\n" +
				"  %v = add i64 %a, -1",
		},
		{
			name: "a sum with a constant that may carry", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %a = and i64 %n, -8\n" +
				"  %v = add nuw i64 %a, 16",
		},
		{
			name: "a sum with a constant up to its type's highest value", op: "umin", value: ir.Operand{Type: "i8", Value: "%v"}, want: 255, wantOK: true,
			body: "  %a = trunc i64 %n to i8\n" +
				"  %b = and i8 %a, 127\n" +
				"  %v = add nuw i8 %b, -128",
		},
		{
			name: "a remainder", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 9, wantOK: true,
			body: "  %v = urem i64 %n, 10",
		},
		{
			name: "a remainder of a limited divisor", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 7, wantOK: true,
			body: "  %a = and i64 %m, 7\n" +
				"  %b = add nuw i64 %a, 1\n" +
				"  %v = urem i64 %n, %b",
		},
		{
			name: "a remainder of any divisor", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %v = urem i64 %n, %m",
		},
		{
			name: "a remainder made from its quotient", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 9, wantOK: true,
			body: "  %a = freeze i64 %n\n" +
				"  %b = udiv i64 %a, 10\n" +
				"  %c = mul i64 %b, 10\n" +
				"  %v = sub i64 %a, %c",
		},
		{
			name: "a difference from another value's quotient", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %b = udiv i64 %m, 10\n" +
				"  %c = mul i64 %b, 10\n" +
				"  %v = sub i64 %n, %c",
		},
		{
			name: "the high side of a signed remainder", op: "smin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 9, wantOK: true,
			body: "  %v = srem i64 %n, 10",
		},
		{
			name: "the low side of a signed remainder", op: "smax", value: ir.Operand{Type: "i64", Value: "%v"}, want: -9, wantOK: true,
			body: "  %v = srem i64 %n, -10",
		},
		{
			name: "the absolute value of a signed remainder", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 9, wantOK: true,
			body: "  %a = srem i64 %n, 10\n" +
				"  %v = call i64 @llvm.abs.i64(i64 %a, i1 true)",
		},
		{
			name: "the absolute value of any value", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %v = call i64 @llvm.abs.i64(i64 %n, i1 true)",
		},
		{
			name: "a quotient", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: (1<<64 - 1) / 1000, wantOK: true,
			body: "  %v = udiv i64 %n, 1000",
		},
		{
			name: "a quotient of a limited dividend", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 6, wantOK: true,
			body: "  %a = and i64 %n, 63\n" +
				"  %v = udiv i64 %a, 10",
		},
		{
			name: "a quotient where the dividend is below a constant", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 14, wantOK: true,
			body: "  %c = icmp ult i64 %n, 100\n" +
				"  br i1 %c, label %in, label %out\n" +
				"in:\n" +
				"  %v = udiv i64 %n, 7\n" +
				"  br label %out\n" +
				"out:",
		},
		{
			name: "a quotient where the dividend is not above a constant", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 14, wantOK: true,
			body: "  %c = icmp ugt i64 %n, 100\n" +
				"  br i1 %c, label %out, label %in\n" +
				"in:\n" +
				"  %v = udiv i64 %n, 7\n" +
				"  br label %out\n" +
				"out:",
		},
		{
			name: "a quotient where the dividend is above a constant", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: (1<<64 - 1) / 7, wantOK: true,
			body: "  %c = icmp ugt i64 %n, 100\n" +
				"  br i1 %c, label %in, label %out\n" +
				"in:\n" +
				"  %v = udiv i64 %n, 7\n" +
				"  br label %out\n" +
				"out:",
		},
		{
			name: "a quotient where both ways of a branch lead", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: (1<<64 - 1) / 7, wantOK: true,
			body: "  %c = icmp ult i64 %n, 100\n" +
				"  br i1 %c, label %in, label %in\n" +
				"in:\n" +
				"  %v = udiv i64 %n, 7\n" +
				"  br label %out\n" +
				"out:",
		},
		{
			name: "a count of bits", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 64, wantOK: true,
			body: "  %v = call range(i64 0, 65) i64 @llvm.ctlz.i64(i64 %n, i1 false)",
		},
		{
			name: "a count of the zero bits of a value that is not 0", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"}, want: 63, wantOK: true,
			body: "  %v = call range(i64 0, 65) i64 @llvm.ctlz.i64(i64 %n, i1 true)",
		},
		{
			name: "a call with a signed range", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %v = call range(i64 -1, 65) i64 @f(i64 %n)",
		},
		{
			name: "a truncated value of more bits than any limit", op: "umin", value: ir.Operand{Type: "i64", Value: "%v"},
			body: "  %a = zext i64 %n to i128\n" +
				"  %b = and i128 %a, 63\n" +
				"  %v = trunc i128 %b to i64",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := ir.Parse("define void @prog(i64 %n, i64 %m, i32 %w) {\nentry:\n" + tt.body + "\n  ret void\n}\n")
			if err != nil {
				t.Fatal(err)
			}
			got, ok := newLimitFinder(m.Functions[0]).limitOf(tt.op, tt.value)
			if ok != tt.wantOK || ok && got != tt.want {
				t.Errorf("limitOf() = %d, %v, want %d, %v", got, ok, tt.want, tt.wantOK)
			}
		})
	}
}
