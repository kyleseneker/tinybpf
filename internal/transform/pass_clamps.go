package transform

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// clampsModule compiles each min or max that a constant limits, such as min(n, 64) or if n > 64 { n = 64 }, to a
// comparison of the register that holds the result with the constant, as C's bpf_clamp_umax macros do. llc may compare
// n and leave the result in a copy, if the program uses n too, and the verifier of Linux 6.6 and older then takes the
// result for unbounded. A min of two variables, one of which a constant limits, is compared with the constant after
// llc's own comparison of the two. So is the result of each division, remainder, or count of bits that an address, an
// argument, or a loop needs the bounds of, such as n%10 in digits[n%10]: opt removes Go's check of the index, knowing
// that it holds, but the verifier can't tell from how llc computes one. An index such as 63-n is subtracted from 63 first.
func clampsModule(m *ir.Module) {
	for _, fn := range m.Functions {
		clampFunction(fn)
	}
}

// clampFunction limits the values of fn, as clampsModule does.
func clampFunction(fn *ir.Function) {
	limits := newLimitFinder(fn)
	clamps := make(map[*ir.Instruction]*clamp)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if c := limits.clampOf(block, inst); c != nil {
				clamps[inst] = c
			}
		}
	}
	n := 0
	for _, block := range fn.Blocks {
		for _, inst := range slices.Clone(block.Instructions) {
			c := clamps[inst]
			if c == nil {
				continue
			}
			c.temp = fmt.Sprintf("%%clamp.%d", n)
			n++
			at := slices.Index(block.Instructions, inst)
			switch {
			case minMaxOp(inst) != "" && splitUses(fn, block, inst, c.temp):
				c.name = c.temp
				at++
			case c.value == inst.SSAName: // LLVM numbers unnamed values in order, so c takes the call's name
				inst.SSAName = c.temp + ".of"
				c.value = inst.SSAName
				at++
			default:
				block.Instructions = slices.Delete(block.Instructions, at, at+1)
			}
			block.Instructions = slices.Insert(block.Instructions, at, c.instructions()...)
		}
	}
	keepDifferences(fn)
}

// keepDifferences compiles each index of fn that is a constant less a value, such as 63-n, to a sub that llc can't change.
// It would add 63 to the address of the array, less n, which the verifier rejects, as that may be before the array.
func keepDifferences(fn *ir.Function) {
	f := newLimitFinder(fn)
	kept := make(map[*ir.Instruction]bool)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.Op == "getelementptr" {
				kept[f.defs[inst.Operands[len(inst.Operands)-1].Value]] = true
			}
		}
	}
	n := 0
	for _, block := range fn.Blocks {
		for _, index := range slices.Clone(block.Instructions) {
			difference := index
			if index.Op == "zext" {
				difference = f.defs[index.Operands[0].Value]
			}
			if !kept[index] || difference == nil || difference.Op != "sub" || !isInteger(difference.Operands[0]) ||
				index != difference && !slices.Contains(difference.Flags, "nuw") {
				continue
			}
			from, _ := f.limitOf("umin", difference.Operands[0]) // the constant, extended as index is
			less, dbg := difference.Operands[1], dbgAttachment(difference)
			var insts []*ir.Instruction
			if index != difference {
				wide := fmt.Sprintf("%%less.%d", n)
				n++
				insts = append(insts, ir.ParseInstruction(fmt.Sprintf("  %s = zext %s to i64%s", wide, less, dbg)))
				less = ir.Operand{Type: "i64", Value: wide}
			}
			insts = append(insts, ir.ParseInstruction(fmt.Sprintf(`  %s = call i64 asm "$0 -= $2", "=r,0,r"(i64 %d, %s)%s`,
				index.SSAName, from, less, dbg)))
			at := slices.Index(block.Instructions, index)
			block.Instructions = slices.Replace(block.Instructions, at, at+1, insts...)
		}
	}
}

// clamp is a value and the constants that limit it.
type clamp struct {
	name   string // the result's
	typ    string // the result's type, such as i32
	value  string
	limits []limit // one, or those of a signed value on both sides
	temp   string  // what the names of new values start with
	dbg    string  // the debug location, as dbgAttachment returns it
}

// clampOps are the min and max intrinsics' names, with the comparison that holds for a value in their limit, in BPF
// assembly, and the cast that extends their values and the flag of the one that truncates them, losing nothing.
var clampOps = map[string]struct{ comparison, extend, lossless string }{
	"umin": {"<=", "zext", "nuw"},
	"umax": {">=", "zext", "nuw"},
	"smin": {"s<=", "sext", "nsw"},
	"smax": {"s>=", "sext", "nsw"},
}

// clampAsm is the inline assembly that a clamp is compiled to, given its comparison.
const clampAsm = `asm "if $0 %s $2 goto +1\0A$0 = $2"`

// clampOf returns the clamp of the result of inst, an instruction of block, or nil if it needs none. The value of a min or
// max with a constant is its other operand, and of any other clamp, inst's own result.
func (f *limitFinder) clampOf(block *ir.BasicBlock, inst *ir.Instruction) *clamp {
	c := &clamp{name: inst.SSAName, typ: resultType(inst), value: inst.SSAName, dbg: dbgAttachment(inst)}
	if op := minMaxOp(inst); op != "" {
		n, ok := f.limitOf(op, ir.Operand{Type: c.typ, Value: c.value})
		if !ok {
			return nil
		}
		c.limits = []limit{{op, n}}
		for i := range 2 {
			if _, err := strconv.ParseInt(inst.Call.Arg(i).Value, 10, 64); err == nil {
				c.value = inst.Call.Arg(1 - i).Value
			}
		}
		return c
	}
	if c.limits = f.computedLimits(inst); len(c.limits) == 0 || !f.needsBounds(block, inst) {
		return nil
	}
	return c
}

// needsBounds reports whether the verifier has to know the bounds of the result of inst, an instruction of block: whether
// an address, an argument, or how often a loop runs is computed from it, other than through a value that is limited too.
func (f *limitFinder) needsBounds(block *ir.BasicBlock, inst *ir.Instruction) bool {
	seen := map[string]bool{inst.SSAName: true}
	for todo := []string{inst.SSAName}; len(todo) > 0; todo = todo[1:] {
		for _, u := range usesOf(f.fn, todo[0]) {
			switch op := u.inst.Op; {
			case op == "getelementptr" || op == "icmp" && inAnotherLoop(f.fn, u.block, block):
				return true
			case op == "call" && len(f.computedLimits(u.inst)) == 0:
				return true
			case op != "load" && u.inst.SSAName != "" && !seen[u.inst.SSAName] && len(f.computedLimits(u.inst)) == 0:
				seen[u.inst.SSAName] = true
				todo = append(todo, u.inst.SSAName)
			}
		}
	}
	return false
}

// minMaxOp returns the name of the min or max intrinsic of an integer that inst calls, such as umin, or "" if it calls
// none.
func minMaxOp(inst *ir.Instruction) string {
	op, typ, _ := strings.Cut(strings.TrimPrefix(inst.CalleeName(), "llvm."), ".")
	if _, ok := clampOps[op]; !ok || intBits(typ) == 0 {
		return ""
	}
	return op
}

// lowestOf returns the values that inst is the lowest of, if it is a call of llvm.umin or the clamp that one was compiled
// to, or else nil.
func lowestOf(inst *ir.Instruction) []ir.Operand {
	if minMaxOp(inst) == "umin" ||
		inst.Call != nil && strings.HasPrefix(inst.Call.Callee, fmt.Sprintf(clampAsm, clampOps["umin"].comparison)) {
		return inst.Call.Args
	}
	return nil
}

// instructions returns those that c is compiled to. They compare 64 bits, as every BPF CPU version can, from which the
// verifier knows the bounds of the lower 32 too.
func (c *clamp) instructions() []*ir.Instruction {
	op, value, result := clampOps[c.limits[0].op], c.value, c.name
	var insts []*ir.Instruction
	emit := func(format string, args ...any) {
		insts = append(insts, ir.ParseInstruction("  "+fmt.Sprintf(format, args...)+c.dbg))
	}
	if c.typ != "i64" {
		value, result = c.temp+".in", c.temp+".out"
		emit("%s = %s %s %s to i64", value, op.extend, c.typ, c.value)
	}
	for i, limit := range c.limits {
		constraint, limited := "i", result
		if limit.value != int64(int32(limit.value)) { //nolint:gosec // whether it fits an immediate, which its sign extends
			constraint = "r"
		}
		if i < len(c.limits)-1 {
			limited = c.temp + "." + limit.op
		}
		emit(`%s = call i64 %s, "=r,0,%s"(i64 %s, i64 %d)`, limited, fmt.Sprintf(clampAsm, clampOps[limit.op].comparison),
			constraint, value, limit.value)
		value = limited
	}
	if c.typ != "i64" {
		emit("%s = trunc %s i64 %s to %s", c.name, op.lossless, result, c.typ)
	}
	return insts
}

// splitUses makes fn use clamped, a new name, in place of the result of inst, a min or max of block, except in the
// comparisons that llc splits, and reports whether there are any: if not, it changes nothing. llc makes a loop's
// i < min(n, 64), of a min outside the loop, i < n && i < 64, without which a verifier can't tell where the loop ends.
func splitUses(fn *ir.Function, block *ir.BasicBlock, inst *ir.Instruction, clamped string) bool {
	uses := usesOf(fn, inst.SSAName)
	split := splitComparisons(fn, block, inst, uses)
	extended := make(map[*ir.Instruction][]use) // the uses of each extension of the result that such a comparison uses
	for _, u := range uses {
		if u.inst.Op != "zext" && u.inst.Op != "sext" {
			continue
		}
		extUses := usesOf(fn, u.inst.SSAName)
		if s := splitComparisons(fn, block, inst, extUses); len(s) > 0 {
			extended[u.inst] = slices.DeleteFunc(extUses, func(u use) bool { return slices.Contains(s, u.inst) })
		}
	}
	if len(split) == 0 && len(extended) == 0 {
		return false
	}
	for i, u := range uses {
		others, isExtended := extended[u.inst]
		switch {
		case slices.Contains(split, u.inst) || isExtended && len(others) == 0:
		case isExtended:
			ext := ir.ParseInstruction(u.inst.String())
			ext.SSAName = fmt.Sprintf("%s.ext.%d", clamped, i)
			ext.ReplaceValue(inst.SSAName, clamped)
			u.block.Instructions = slices.Insert(u.block.Instructions, slices.Index(u.block.Instructions, u.inst)+1, ext)
			for _, other := range others {
				other.inst.ReplaceValue(u.inst.SSAName, ext.SSAName)
			}
		default:
			u.inst.ReplaceValue(inst.SSAName, clamped)
		}
	}
	return true
}

// splitComparisons returns the comparisons among uses, those of the result of inst, a min or max of block, or of its
// extension, that llc splits: a comparison of order, signed only for a signed min or max, in a loop that inst is not in.
func splitComparisons(fn *ir.Function, block *ir.BasicBlock, inst *ir.Instruction, uses []use) []*ir.Instruction {
	var split []*ir.Instruction
	for _, u := range uses {
		if u.inst.Op != "icmp" || u.inst.Pred == "eq" || u.inst.Pred == "ne" ||
			u.inst.Pred[0] == 's' && minMaxOp(inst)[0] != 's' || !inAnotherLoop(fn, u.block, block) {
			continue
		}
		split = append(split, u.inst)
	}
	return split
}

// inAnotherLoop reports whether block, a block of fn, is in a loop that from is not in, or not the innermost around it.
func inAnotherLoop(fn *ir.Function, block, from *ir.BasicBlock) bool {
	if block == from {
		return false
	}
	around, own := loopsAround(fn, block), loopsAround(fn, from)
	return len(around) > 0 && (len(own) == 0 || own[0].header != around[0].header)
}
