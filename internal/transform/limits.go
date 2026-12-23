package transform

import (
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// limit is a constant that a value is not above, or not below.
type limit struct {
	op    string // umin, umax, smin, or smax
	value int64  // extended to 64 bits, as op's extension extends the value it limits
}

// limitFinder finds the constants that limit the values of a function.
type limitFinder struct {
	fn    *ir.Function
	defs  map[string]*ir.Instruction
	preds map[*ir.BasicBlock][]*ir.BasicBlock
}

// newLimitFinder returns the limitFinder of fn.
func newLimitFinder(fn *ir.Function) *limitFinder {
	return &limitFinder{fn: fn, defs: ssaDefs(fn), preds: predecessors(fn)}
}

// limitOf returns the constant, extended to 64 bits, that v is not above, if op is a min, or below, if it is a max, and
// whether there is one: v itself, or the limit of what computes v, such as a min or max of the same op, before any cast
// that keeps the order.
func (f *limitFinder) limitOf(op string, v ir.Operand) (int64, bool) {
	if intBits(v.Type) == 0 {
		return 0, false
	}
	if n, err := strconv.ParseInt(v.Value, 10, 64); err == nil {
		if op[0] == 'u' {
			n &= int64(highest(v.Type)) //nolint:gosec // a mask
		}
		return n, true
	}
	def := f.defs[v.Value]
	switch {
	case def == nil:
		return 0, false
	case minMaxOp(def) == op:
		a, limitsA := f.limitOf(op, def.Call.Arg(0))
		b, limitsB := f.limitOf(op, def.Call.Arg(1))
		if !limitsA || limitsB && isTighter(op, b, a) {
			return b, limitsB
		}
		return a, true
	case def.Op == "freeze" || def.Op == clampOps[op].extend:
		return f.limitOf(op, def.Operands[0])
	case op == "umin" && slices.Contains([]string{"and", "add", "trunc"}, def.Op):
		return f.unsignedLimit(def)
	}
	return f.computedLimit(op, def)
}

// unsignedLimit returns the highest value, extended to 64 bits, that inst, an and, an add, or a trunc, gives for the
// highest ones of its operands, and whether that is known and fits its type.
func (f *limitFinder) unsignedLimit(inst *ir.Instruction) (int64, bool) {
	if inst.Op == "and" {
		return f.limitOf("umin", inst.Operands[1]) // a constant, if there is one
	}
	n, ok := f.limitOf("umin", inst.Operands[0])
	most := highest(resultType(inst))
	if inst.Op == "add" {
		more, isLimited := f.limitOf("umin", inst.Operands[1])
		ok = ok && isLimited && slices.Contains(inst.Flags, "nuw") && uint64(more) <= most //nolint:gosec // unsigned
		n, most = n+more, most-uint64(more)                                                //nolint:gosec // unsigned
	}
	return n, ok && uint64(n) <= most //nolint:gosec // unsigned
}

// highest returns the highest unsigned value of typ, an integer type of up to 64 bits.
func highest(typ string) uint64 {
	return ^uint64(0) >> (64 - intBits(typ))
}

// maxOffset is where the offsets end that the verifier lets a program add to an address: a higher limit is of no use.
const maxOffset = 1 << 29

// computedLimits returns the limits that computedLimit finds of the result of inst, if they are of use.
func (f *limitFinder) computedLimits(inst *ir.Instruction) []limit {
	var limits []limit
	for _, op := range []string{"umin", "smin", "smax"} {
		if n, ok := f.computedLimit(op, inst); ok && n < maxOffset {
			limits = append(limits, limit{op, n})
		}
	}
	return limits
}

// computedLimit returns the constant, extended to 64 bits, that limits the result of inst, as limitOf does, if inst is a
// division or a remainder, or a call whose range opt knows, such as that of llvm.ctlz.
func (f *limitFinder) computedLimit(op string, inst *ir.Instruction) (int64, bool) {
	remainder, by := f.remainderOf(inst)
	switch {
	case intBits(resultType(inst)) == 0:
		return 0, false
	case remainder == "srem" && op != "umin":
		n, err := strconv.ParseInt(by.Value, 10, 64)
		n = max(n, -n) - 1 // the remainder has the sign of what is divided
		if op == "smax" {
			return -n, err == nil && n >= 0
		}
		return n, err == nil && n >= 0 && op == "smin"
	case op != "umin":
		return 0, false
	case remainder == "urem":
		n, ok := f.limitOf(op, by)
		return n - 1, ok && n != 0
	case inst.Op == "udiv" && isInteger(inst.Operands[1]):
		n, _ := f.limitOf(op, inst.Operands[1])
		return int64(f.dividendLimit(inst) / uint64(n)), true //nolint:gosec // unsigned limits
	case strings.HasPrefix(inst.CalleeName(), "llvm.abs."):
		highest, limitsHigh := f.limitOf("smin", inst.Call.Arg(0))
		lowest, limitsLow := f.limitOf("smax", inst.Call.Arg(0))
		return max(highest, -lowest), limitsHigh && limitsLow
	}
	return rangeLimit(inst)
}

// resultType returns the type of the integer that inst, a call or arithmetic, defines.
func resultType(inst *ir.Instruction) string {
	switch {
	case inst.Call != nil:
		return inst.Call.RetType
	case inst.Type != "":
		return inst.Type
	case len(inst.Operands) > 0:
		return inst.Operands[0].Type
	}
	return ""
}

// isInteger reports whether v is an integer constant.
func isInteger(v ir.Operand) bool {
	_, err := strconv.ParseInt(v.Value, 10, 64)
	return err == nil
}

// remainderOf returns urem or srem, if inst computes such a remainder, and what it divides by. If the program uses the
// quotient too, opt makes the remainder n - n/by*by.
func (f *limitFinder) remainderOf(inst *ir.Instruction) (op string, by ir.Operand) {
	switch inst.Op {
	case "urem", "srem":
		return inst.Op, inst.Operands[1]
	case "sub":
		product := f.defs[inst.Operands[1].Value]
		if product == nil || product.Op != "mul" {
			return "", by
		}
		quotient := f.defs[product.Operands[0].Value]
		if quotient == nil || quotient.Op != "udiv" && quotient.Op != "sdiv" ||
			quotient.Operands[0].Value != inst.Operands[0].Value || quotient.Operands[1].Value != product.Operands[1].Value {
			return "", by
		}
		return quotient.Op[:1] + "rem", product.Operands[1]
	}
	return "", by
}

// dividendLimit returns the highest value that what div, a udiv, divides may be: by what computes it, or by the
// comparisons with constants that lead to div's block.
func (f *limitFinder) dividendLimit(div *ir.Instruction) uint64 {
	dividend := div.Operands[0]
	most := highest(dividend.Type)
	if n, ok := f.limitOf("umin", dividend); ok {
		most = uint64(n) //nolint:gosec // an unsigned limit
	}
	if def := f.defs[dividend.Value]; def != nil && def.Op == "freeze" {
		dividend = def.Operands[0]
	}
	at := slices.IndexFunc(f.fn.Blocks, func(b *ir.BasicBlock) bool { return slices.Contains(b.Instructions, div) })
	for block := f.fn.Blocks[at]; len(f.preds[block]) == 1; block = f.preds[block][0] {
		most = min(most, f.branchLimit(f.preds[block][0], block, dividend))
	}
	return most
}

// branchLimit returns the highest value that v may be in block, by how from, the only block before it, branches there.
func (f *limitFinder) branchLimit(from, block *ir.BasicBlock, v ir.Operand) uint64 {
	most, branch := highest(v.Type), terminator(from)
	if branch.Op != "br" || len(branch.Blocks) != 2 || branch.Blocks[0] == branch.Blocks[1] {
		return most
	}
	comparison := f.defs[branch.Operands[0].Value]
	if comparison == nil || comparison.Op != "icmp" || comparison.Operands[0].Value != v.Value ||
		!isInteger(comparison.Operands[1]) {
		return most
	}
	n, _ := f.limitOf("umin", comparison.Operands[1])
	switch holds := branch.Blocks[0] == blockRef(block); {
	case comparison.Pred == "ult" && holds && n != 0:
		return uint64(n - 1) //nolint:gosec // an unsigned limit
	case comparison.Pred == "ugt" && !holds:
		return uint64(n) //nolint:gosec // an unsigned limit
	}
	return most
}

// rangeLimit returns the highest value of the range that opt gives the results of the call that inst is, such as
// range(i64 0, 65), and whether it gives one of unsigned values. A count of the zero bits on a side of a value that is not
// 0, as the call's second argument then says, is less than all of them.
func rangeLimit(inst *ir.Instruction) (int64, bool) {
	if inst.Call == nil {
		return 0, false
	}
	if name := inst.CalleeName(); (strings.HasPrefix(name, "llvm.ctlz.") || strings.HasPrefix(name, "llvm.cttz.")) &&
		inst.Call.Arg(1).Value == "true" {
		return int64(intBits(inst.Call.RetType) - 1), true
	}
	_, after, _ := strings.Cut(inst.Call.RetAttrs, "range("+inst.Call.RetType+" ")
	low, after, _ := strings.Cut(after, ", ")
	high, _, _ := strings.Cut(after, ")")
	from, err := strconv.ParseInt(low, 10, 64)
	to, errTo := strconv.ParseInt(high, 10, 64)
	return to - 1, err == nil && errTo == nil && 0 <= from && from < to
}

// isTighter reports whether the limit a of op, a min or max, is tighter than b.
func isTighter(op string, a, b int64) bool {
	switch op {
	case "umin":
		return uint64(a) < uint64(b) //nolint:gosec // an unsigned limit
	case "umax":
		return uint64(a) > uint64(b) //nolint:gosec // an unsigned limit
	case "smin":
		return a < b
	}
	return a > b
}

// intBits returns the size of typ, an integer type of up to 64 bits, such as i32, or 0 if it is another type.
func intBits(typ string) int {
	digits, isInt := strings.CutPrefix(typ, "i")
	bits, err := strconv.Atoi(digits)
	if !isInt || err != nil || bits > 64 {
		return 0
	}
	return bits
}
