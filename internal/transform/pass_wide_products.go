package transform

import (
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// wideProductsModule computes each product of more than 64 bits, and each check that a product fits in 64, from products
// that do, as BPF's instructions multiply no more, and llc would call a function of compiler-rt's. opt makes such a
// product of bits.Mul64, and of a loop that sums its counter, and such a check of a > math.MaxUint64/b.
func wideProductsModule(m *ir.Module) {
	p := newPlaces(m)
	for _, fn := range m.Functions {
		w := &productWriter{newBlockWriter(p, fn, "product")}
		w.rewrite(fn, func(inst *ir.Instruction) bool {
			switch {
			case inst.Op == "mul" && isWide(inst.Operands[0].Type):
				w.wide(inst)
			case inst.CalleeName() == "llvm.umul.with.overflow.i64":
				w.checked(inst, false)
			case inst.CalleeName() == "llvm.smul.with.overflow.i64":
				w.checked(inst, true)
			default:
				return false
			}
			return true
		})
	}
}

// isWide reports whether typ is an integer type of more than 64 bits, and at most 128.
func isWide(typ string) bool {
	digits, isInt := strings.CutPrefix(typ, "i")
	bits, err := strconv.Atoi(digits)
	return isInt && err == nil && bits > 64 && bits <= 128
}

// productWriter writes a function anew with its wide products computed from ones of 64 bits.
type productWriter struct {
	*blockWriter
}

// wide writes the value of inst, a product of a type isWide reports: the low 64 bits of each operand give a product of 128
// bits, and the high bits of each times the low ones of the other are part of its high 64.
func (w *productWriter) wide(inst *ir.Instruction) {
	typ := inst.Operands[0].Type
	x, xHigh := w.halves(typ, inst.Operands[0].Value)
	y, yHigh := w.halves(typ, inst.Operands[1].Value)
	low, high := w.full(x, y)
	high = w.value("add i64 %s, %s", high, w.value("mul i64 %s, %s", xHigh, y))
	high = w.value("add i64 %s, %s", high, w.value("mul i64 %s, %s", x, yHigh))
	high = w.value("shl %s %s, 64", typ, w.value("zext i64 %s to %s", high, typ))
	w.emit("%s = or %s %s, %s", inst.SSAName, typ, high, w.value("zext i64 %s to %s", low, typ))
}

// checked writes the value of inst, a call that returns the low 64 bits of a product and whether they are not all of it:
// whether the high 64 of the product of the operands, as isSigned says to read them, are not only their sign.
func (w *productWriter) checked(inst *ir.Instruction, isSigned bool) {
	x, y := inst.Call.Arg(0).Value, inst.Call.Arg(1).Value
	low, high := w.full(x, y)
	sign := "0"
	if isSigned {
		// A negative operand is 1<<64 less than the unsigned one its bits are.
		high = w.value("sub i64 %s, %s", high, w.value("and i64 %s, %s", w.value("ashr i64 %s, 63", x), y))
		high = w.value("sub i64 %s, %s", high, w.value("and i64 %s, %s", w.value("ashr i64 %s, 63", y), x))
		sign = w.value("ashr i64 %s, 63", low)
	}
	overflows := w.value("icmp ne i64 %s, %s", high, sign)
	result := w.value("insertvalue { i64, i1 } poison, i64 %s, 0", low)
	w.emit("%s = insertvalue { i64, i1 } %s, i1 %s, 1", inst.SSAName, result, overflows)
}

// full writes the low and high 64 bits of the product of x and y, unsigned 64-bit values, and returns them. It adds up the
// products of their 32-bit halves, as bits.Mul64 does.
func (w *productWriter) full(x, y string) (low, high string) {
	const mask = "and i64 %s, 4294967295"
	xLow, xHigh := w.value(mask, x), w.value("lshr i64 %s, 32", x)
	yLow, yHigh := w.value(mask, y), w.value("lshr i64 %s, 32", y)
	middle := w.value("add i64 %s, %s", w.value("mul i64 %s, %s", xHigh, yLow),
		w.value("lshr i64 %s, 32", w.value("mul i64 %s, %s", xLow, yLow)))
	carry := w.value("add i64 %s, %s", w.value("mul i64 %s, %s", xLow, yHigh), w.value(mask, middle))
	high = w.value("add i64 %s, %s", w.value("mul i64 %s, %s", xHigh, yHigh), w.value("lshr i64 %s, 32", middle))
	high = w.value("add i64 %s, %s", high, w.value("lshr i64 %s, 32", carry))
	return w.value("mul i64 %s, %s", x, y), high
}

// halves writes the low 64 bits of v, a value of the wide type typ, and those above them, and returns them.
func (w *productWriter) halves(typ, v string) (low, high string) {
	return w.value("trunc %s %s to i64", typ, v),
		w.value("trunc %s %s to i64", typ, w.value("lshr %s %s, 64", typ, v))
}

// value writes the instruction that format and args make, and returns the new name of its value.
func (w *productWriter) value(format string, args ...any) string {
	name := w.name()
	w.emit("%s = "+format, append([]any{name}, args...)...)
	return name
}
