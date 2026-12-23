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
// llc's own comparison of the two.
func clampsModule(m *ir.Module) {
	for _, fn := range m.Functions {
		clampFunction(fn)
	}
}

// clampFunction compiles fn's calls of LLVM's min and max intrinsics, as clampsModule does.
func clampFunction(fn *ir.Function) {
	defs := ssaDefs(fn)
	clamps := make(map[*ir.Instruction]*clamp)
	for _, def := range defs {
		if c := clampOf(def, defs); c != nil {
			clamps[def] = c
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
			case splitUses(fn, block, inst, c.temp):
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
}

// clamp is a value and the constant that limits it.
type clamp struct {
	op    string // umin, umax, smin, or smax
	name  string // the result's
	typ   string // the result's type, such as i32
	value string
	limit int64  // extended to 64 bits, as op's extension extends the value
	temp  string // what the names of new values start with
	dbg   string // the debug location, as dbgAttachment returns it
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

// clampOf returns the clamp that inst is, given its function's values, or nil if it is no min or max or no constant
// limits it. The clamp's value is inst's other operand, or inst's own result if neither operand is the constant.
func clampOf(inst *ir.Instruction, defs map[string]*ir.Instruction) *clamp {
	op := minMaxOp(inst)
	if op == "" {
		return nil
	}
	limit, ok := limitOf(op, ir.Operand{Type: inst.Call.RetType, Value: inst.SSAName}, defs)
	if !ok {
		return nil
	}
	c := &clamp{op: op, name: inst.SSAName, typ: inst.Call.RetType, value: inst.SSAName, limit: limit, dbg: dbgAttachment(inst)}
	for i := range 2 {
		if _, err := strconv.ParseInt(inst.Call.Arg(i).Value, 10, 64); err == nil {
			c.value = inst.Call.Arg(1 - i).Value
		}
	}
	return c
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

// intBits returns the size of typ, an integer type of up to 64 bits, such as i32, or 0 if it is another type.
func intBits(typ string) int {
	digits, isInt := strings.CutPrefix(typ, "i")
	bits, err := strconv.Atoi(digits)
	if !isInt || err != nil || bits > 64 {
		return 0
	}
	return bits
}

// limitOf returns the constant, extended to 64 bits, that v, a value of the function whose values defs defines, is not
// above, if op is a min, or below, if it is a max, and whether there is one: v itself, or the limit of the same op,
// before any cast that keeps the order.
func limitOf(op string, v ir.Operand, defs map[string]*ir.Instruction) (int64, bool) {
	if n, err := strconv.ParseInt(v.Value, 10, 64); err == nil {
		if op[0] == 'u' {
			n &= int64(^uint64(0) >> (64 - intBits(v.Type))) //nolint:gosec // a mask
		}
		return n, true
	}
	def := defs[v.Value]
	switch {
	case def == nil:
	case minMaxOp(def) == op:
		a, limitsA := limitOf(op, def.Call.Arg(0), defs)
		b, limitsB := limitOf(op, def.Call.Arg(1), defs)
		if !limitsA || limitsB && isTighter(op, b, a) {
			return b, limitsB
		}
		return a, true
	case def.Op == clampOps[op].extend:
		return limitOf(op, def.Operands[0], defs)
	case def.Op == "trunc" && op == "umin":
		limit, ok := limitOf(op, def.Operands[0], defs)
		return limit, ok && uint64(limit)>>intBits(def.Type) == 0 //nolint:gosec // an unsigned limit
	}
	return 0, false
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

// instructions returns those that c is compiled to. They compare 64 bits, as every BPF CPU version can, from which the
// verifier knows the bounds of the lower 32 too.
func (c *clamp) instructions() []*ir.Instruction {
	op := clampOps[c.op]
	value, result := c.value, c.name
	if c.typ != "i64" {
		value, result = c.temp+".in", c.temp+".out"
	}
	constraint := "i"
	if c.limit != int64(int32(c.limit)) { //nolint:gosec // whether it fits an immediate, which its sign extends
		constraint = "r"
	}
	insts := []*ir.Instruction{ir.ParseInstruction(fmt.Sprintf(`  %s = call i64 %s, "=r,0,%s"(i64 %s, i64 %d)%s`,
		result, fmt.Sprintf(clampAsm, op.comparison), constraint, value, c.limit, c.dbg))}
	if c.typ == "i64" {
		return insts
	}
	in := ir.ParseInstruction(fmt.Sprintf("  %s = %s %s %s to i64%s", value, op.extend, c.typ, c.value, c.dbg))
	out := ir.ParseInstruction(fmt.Sprintf("  %s = trunc %s i64 %s to %s%s", c.name, op.lossless, result, c.typ, c.dbg))
	return []*ir.Instruction{in, insts[0], out}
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
			u.inst.Pred[0] == 's' && minMaxOp(inst)[0] != 's' || u.block == block {
			continue
		}
		around, own := loopsAround(fn, u.block), loopsAround(fn, block)
		if len(around) > 0 && (len(own) == 0 || own[0].header != around[0].header) {
			split = append(split, u.inst)
		}
	}
	return split
}
