package transform

import (
	"fmt"
	"math"
	"slices"
	"strconv"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rangeChecksModule makes two comparisons of each that opt made of two, of a value with the ends of a range, if a branch
// depends on it. opt makes n < 8 || n > 64 the comparison n-8 > 56, from which the verifier of Linux 6.12 and older
// learns the bounds of n-8 but not those of n, and n >= 8 && n < 16 the comparison n&-8 == 8, from which that of no Linux
// learns those of n. C programs keep the compiler from that with barrier_var. A value that the program uses only through
// n-8 needs no others. It also compares each 8- or 16-bit value in the register that the program uses it from, for the
// verifier to learn that one's bounds, and computes each address from such a value after the comparison.
func rangeChecksModule(m *ir.Module) {
	for _, fn := range m.Functions {
		restoreComparisons(fn)
		restoreNarrow(fn)
		splitRangeChecks(fn)
		widenNarrow(fn)
		computeAfterChecks(fn)
	}
}

// splitRangeChecks splits fn's range checks, as rangeChecksModule does. It leaves what it replaces, which debug records
// may name and llc drops.
func splitRangeChecks(fn *ir.Function) {
	defs := ssaDefs(fn)
	n := 0
	for _, block := range fn.Blocks {
		for _, inst := range slices.Clone(block.Instructions) {
			r := rangeCheckOf(fn, inst, defs)
			if r == nil || len(usesOf(fn, r.value)) < 2 {
				continue
			}
			for _, u := range usesOf(fn, inst.SSAName) {
				if !isBranchedOn(fn, inst.SSAName, u.inst, r.op()) {
					continue
				}
				name := fmt.Sprintf("%%range.%d", n)
				n++
				insts := r.instructions(name, dbgAttachment(inst))
				if len(usesOf(fn, r.compared)) > 1 { // the program uses n-8 too, whose bounds the comparison gives
					insts = append(insts, ir.ParseInstruction(fmt.Sprintf("  %s.both = %s i1 %s, %s%s", name, r.op(), inst.SSAName,
						name, dbgAttachment(inst))))
					name += ".both"
				}
				u.block.Instructions = slices.Insert(u.block.Instructions, slices.Index(u.block.Instructions, u.inst), insts...)
				u.inst.ReplaceValue(inst.SSAName, name)
			}
		}
	}
}

// rangeCheck is a comparison that tells whether a value is in the range from low to high, or whether it is outside it.
type rangeCheck struct {
	value     string
	typ       string // the value's type, such as i32
	compared  string // the value plus a constant, or with its low bits cleared, which is what the program compares
	low, high int64
	signed    bool // the range is one of signed numbers, such as -4 to 4
	outside   bool
}

// rangeCheckOf returns the range check that inst, an instruction of fn, is, given fn's values, or nil if it is none. Any
// comparison of a sum with a constant tells whether a value is in one range or in the rest; the check is of the smaller one.
func rangeCheckOf(fn *ir.Function, inst *ir.Instruction, defs map[string]*ir.Instruction) *rangeCheck {
	value, offset, limit, ok := comparedSum(fn, inst, defs)
	shift := 64 - intBits(value.Type)
	if !ok || shift == 64 {
		return nil
	}
	// The value's bits are the upper ones of 64, so that arithmetic on them wraps as the value's does.
	r := &rangeCheck{value: value.Value, typ: value.Type, compared: inst.Operands[0].Value,
		outside: inst.Pred == "ugt" || inst.Pred == "ne"}
	unit := int64(1) << shift
	low := -offset << shift
	size := limit << shift // how far high is from low
	if !r.outside {
		size -= unit
	}
	high := low + size
	if size < 0 { // more than half of all values
		low, high, r.outside = high+unit, low-unit, !r.outside
	}
	r.signed = uint64(low) > uint64(high) //nolint:gosec // whether the range is one of unsigned numbers
	if r.signed && low > high {
		return nil
	}
	r.low, r.high = low>>shift, high>>shift
	return r
}

// comparedSum returns the value and the constant whose sum inst, an instruction of fn, compares with limit, as below it,
// or, if inst's predicate is ugt or ne, as above it, and whether inst is such a comparison, given fn's values.
func comparedSum(fn *ir.Function, inst *ir.Instruction, defs map[string]*ir.Instruction) (value ir.Operand, offset, limit int64, ok bool) {
	if inst.Op != "icmp" || defs[inst.Operands[0].Value] == nil {
		return value, 0, 0, false
	}
	compared := defs[inst.Operands[0].Value]
	limit, err := strconv.ParseInt(inst.Operands[1].Value, 10, 64)
	if inst.Pred == "ult" || inst.Pred == "ugt" {
		value, offset, ok = constantAdded(compared)
		return value, offset, limit, ok && err == nil
	}
	size, ok := bitsCleared(compared)
	if !ok || err != nil || inst.Pred != "eq" && inst.Pred != "ne" || limit%size != 0 {
		return value, 0, 0, false
	}
	value, offset = compared.Operands[0], -limit // n&-8 == 8 is n-8 < 8
	if from, more, isSum := constantAdded(defs[value.Value]); isSum && len(usesOf(fn, from.Value)) > 1 {
		value, offset = from, offset+more
	}
	if inst.Pred == "ne" {
		size--
	}
	return value, offset, size, true
}

// constantAdded returns the value and the constant that inst, which may be nil, adds, and whether it is such an add.
func constantAdded(inst *ir.Instruction) (value ir.Operand, n int64, ok bool) {
	if inst == nil || inst.Op != "add" {
		return ir.Operand{}, 0, false
	}
	n, err := strconv.ParseInt(inst.Operands[1].Value, 10, 64)
	return inst.Operands[0], n, err == nil
}

// bitsCleared returns the power of two whose multiples inst, an and, rounds a value down to, and whether it does.
func bitsCleared(inst *ir.Instruction) (size int64, ok bool) {
	if inst.Op != "and" {
		return 0, false
	}
	mask, err := strconv.ParseInt(inst.Operands[1].Value, 10, 64)
	return -mask, err == nil && mask < 0 && -mask&(-mask-1) == 0 && mask != math.MinInt64
}

// op returns the operation that joins the comparisons r is made of.
func (r *rangeCheck) op() string {
	if r.outside {
		return "or"
	}
	return "and"
}

// instructions returns the comparisons of r's value with the ends of its range, and the operation that joins them into
// the value named name, with the debug location dbg.
func (r *rangeCheck) instructions(name, dbg string) []*ir.Instruction {
	low, high := "ge", "le"
	if r.outside {
		low, high = "lt", "gt"
	}
	sign := "u"
	if r.signed {
		sign = "s"
	}
	return []*ir.Instruction{
		ir.ParseInstruction(fmt.Sprintf("  %s.low = icmp %s%s %s %s, %d%s", name, sign, low, r.typ, r.value, r.low, dbg)),
		ir.ParseInstruction(fmt.Sprintf("  %s.high = icmp %s%s %s %s, %d%s", name, sign, high, r.typ, r.value, r.high, dbg)),
		ir.ParseInstruction(fmt.Sprintf("  %s = %s i1 %s.low, %s.high%s", name, r.op(), name, name, dbg)),
	}
}

// isBranchedOn reports whether by, which uses the condition named cond in fn, is a branch, or makes it part of the
// condition of branches alone that op, and or or, joins throughout: llc then branches on each part, and otherwise computes
// the whole as a number, from which the verifier learns nothing.
func isBranchedOn(fn *ir.Function, cond string, by *ir.Instruction, op string) bool {
	switch by.Op {
	case "br":
		return true
	case op:
	case "select": // LLVM writes a && b as select i1 a, i1 b, i1 false, and a || b as select i1 a, i1 true, i1 b
		if op == "and" && by.Operands[2].Value != "false" || op == "or" && by.Operands[1].Value != "true" {
			return false
		}
	default:
		return false
	}
	uses := usesOf(fn, by.SSAName)
	return len(uses) > 0 && !slices.ContainsFunc(uses, func(u use) bool { return !isBranchedOn(fn, by.SSAName, u.inst, op) })
}
