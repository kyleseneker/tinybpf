package transform

import (
	"fmt"
	"slices"
	"strconv"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rangeChecksModule makes two comparisons of each that opt made of two, of a value with the ends of a range, if a branch
// depends on it. opt makes n < 8 || n > 64 the comparison n-8 > 56, from which the verifier of Linux 6.12 and older
// learns the bounds of n-8 but not those of n, which C programs keep the compiler from with barrier_var. A value that the
// program uses only through n-8 needs no others. It also compares each 8- or 16-bit value in the register that the program
// uses it from, for the verifier to learn that one's bounds.
func rangeChecksModule(m *ir.Module) {
	for _, fn := range m.Functions {
		restoreComparisons(fn)
		restoreNarrow(fn)
		splitRangeChecks(fn)
		widenNarrow(fn)
	}
}

// splitRangeChecks splits fn's range checks, as rangeChecksModule does. It leaves what it replaces, which debug records
// may name and llc drops.
func splitRangeChecks(fn *ir.Function) {
	defs := ssaDefs(fn)
	n := 0
	for _, block := range fn.Blocks {
		for _, inst := range slices.Clone(block.Instructions) {
			r := rangeCheckOf(inst, defs)
			if r == nil || len(usesOf(fn, r.value)) < 2 || !isBranchedOn(fn, inst.SSAName, r.op()) {
				continue
			}
			name := fmt.Sprintf("%%range.%d", n)
			n++
			insts := r.instructions(name, dbgAttachment(inst))
			if len(usesOf(fn, r.offset)) > 1 { // the program uses n-8 too, whose bounds the comparison gives
				insts = append(insts, ir.ParseInstruction(fmt.Sprintf("  %s.both = %s i1 %s, %s%s", name, r.op(), inst.SSAName,
					name, dbgAttachment(inst))))
				name += ".both"
			}
			u := usesOf(fn, inst.SSAName)[0]
			u.block.Instructions = slices.Insert(u.block.Instructions, slices.Index(u.block.Instructions, u.inst), insts...)
			u.inst.ReplaceValue(inst.SSAName, name)
		}
	}
}

// rangeCheck is a comparison that tells whether a value is in the range from low to high, or whether it is outside it.
type rangeCheck struct {
	value     string
	typ       string // the value's type, such as i32
	offset    string // the value plus a constant, which is what the program compares
	low, high int64
	signed    bool // the range is one of signed numbers, such as -4 to 4
	outside   bool
}

// rangeCheckOf returns the range check that inst is, given its function's values, or nil if it is none. Any comparison
// of a sum with a constant tells whether a value is in one range or in the rest; the check is of the smaller one.
func rangeCheckOf(inst *ir.Instruction, defs map[string]*ir.Instruction) *rangeCheck {
	if inst.Op != "icmp" || inst.Pred != "ult" && inst.Pred != "ugt" {
		return nil
	}
	sum := defs[inst.Operands[0].Value]
	if sum == nil || sum.Op != "add" {
		return nil
	}
	offset, isConst := strconv.ParseInt(sum.Operands[1].Value, 10, 64)
	limit, isLimit := strconv.ParseInt(inst.Operands[1].Value, 10, 64)
	shift := 64 - intBits(sum.Operands[0].Type)
	if isConst != nil || isLimit != nil || shift == 64 {
		return nil
	}
	// The value's bits are the upper ones of 64, so that arithmetic on them wraps as the value's does.
	r := &rangeCheck{value: sum.Operands[0].Value, typ: sum.Operands[0].Type, offset: sum.SSAName, outside: inst.Pred == "ugt"}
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

// isBranchedOn reports whether the one use in fn of the condition named cond is a branch, or part of one's condition
// that op, and or or, joins throughout: llc then branches on each part, and otherwise computes the whole as a number,
// from which the verifier learns nothing.
func isBranchedOn(fn *ir.Function, cond, op string) bool {
	uses := usesOf(fn, cond)
	if len(uses) != 1 {
		return false
	}
	switch inst := uses[0].inst; inst.Op {
	case "br":
		return true
	case op:
		return isBranchedOn(fn, inst.SSAName, op)
	case "select": // LLVM writes a && b as select i1 a, i1 b, i1 false, and a || b as select i1 a, i1 true, i1 b
		joined := op == "and" && inst.Operands[2].Value == "false" || op == "or" && inst.Operands[1].Value == "true"
		return joined && isBranchedOn(fn, inst.SSAName, op)
	}
	return false
}
