package transform

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// comparePredicates are the predicates that llvm.bpf.compare's first argument names, from 32 on, as LLVM numbers them.
var comparePredicates = []string{"eq", "ne", "ugt", "uge", "ult", "ule", "sgt", "sge", "slt", "sle"}

// restoreComparisons makes each call of llvm.bpf.compare in fn the icmp that opt's BPF passes made it of, to keep opt from
// joining it with another, as llc does before anything else.
func restoreComparisons(fn *ir.Function) {
	for _, block := range fn.Blocks {
		for i, inst := range block.Instructions {
			if !strings.HasPrefix(inst.CalleeName(), "llvm.bpf.compare.") {
				continue
			}
			n, err := strconv.Atoi(inst.Call.Arg(0).Value)
			if n -= 32; err != nil || n < 0 || n >= len(comparePredicates) {
				continue
			}
			a, b := inst.Call.Arg(1), inst.Call.Arg(2)
			block.Instructions[i] = ir.ParseInstruction(fmt.Sprintf("  %s = icmp %s %s %s, %s%s", inst.SSAName,
				comparePredicates[n], a.Type, a.Value, b.Value, dbgAttachment(inst)))
		}
	}
}

// restoreNarrow makes each and in fn that keeps the low 8 or 16 bits of a value an extension of the trunc that keeps them
// too, if there is one. opt makes the extension of uint8(n) such an and of n, whose bounds the verifier would not learn
// from a comparison of uint8(n).
func restoreNarrow(fn *ir.Function) {
	n := 0
	for _, block := range fn.Blocks {
		for _, trunc := range slices.Clone(block.Instructions) {
			if trunc.Op != "trunc" || !isNarrow(trunc.Type) || !ir.IsLocal(trunc.Operands[0].Value) {
				continue
			}
			from, low := trunc.Operands[0], fmt.Sprintf("%%low.%d", n)
			mask := strconv.FormatUint(highest(trunc.Type), 10)
			isRestored := false
			for _, u := range usesOf(fn, from.Value) {
				if u.inst.Op != "and" || u.inst.Operands[1].Value != mask {
					continue
				}
				at := slices.Index(u.block.Instructions, u.inst)
				u.block.Instructions[at] = ir.ParseInstruction(fmt.Sprintf("  %s = zext %s %s to %s%s", u.inst.SSAName,
					trunc.Type, low, from.Type, dbgAttachment(u.inst)))
				isRestored = true
			}
			if !isRestored {
				continue
			}
			n++
			for _, u := range usesOf(fn, trunc.SSAName) {
				u.inst.ReplaceValue(trunc.SSAName, low)
			}
			insertAfter(fn, from.Value, fmt.Sprintf("  %s = trunc %s %s to %s", low, from.Type, from.Value, trunc.Type))
		}
	}
}

// widenNarrow extends each 8- or 16-bit value in fn that the program compares with a constant and also uses otherwise, such
// as an index, to 64 bits once, as C's integer promotion does, and compares that. llc would clear the upper bits of its
// register for each use, and the verifier would learn the bounds of a register that only the comparison reads. A loaded
// value has none to clear.
func widenNarrow(fn *ir.Function) {
	defs, n := ssaDefs(fn), 0
	for _, v := range boundNarrow(fn) {
		uses := usesOf(fn, v.Value)
		if def := defs[v.Value]; def != nil && def.Op == "load" ||
			!slices.ContainsFunc(uses, func(u use) bool { return u.inst.Op != "icmp" }) {
			continue
		}
		// The verifier learns most of a signed value from signed comparisons.
		op := "umin"
		if slices.ContainsFunc(uses, func(u use) bool { return u.inst.Op == "icmp" && u.inst.Pred[0] == 's' }) {
			op = "smin"
		}
		name := fmt.Sprintf("%%narrow.%d", n)
		n++
		for _, u := range uses {
			if limit, ok := constantIn(u.inst, v, op); ok {
				*u.inst = *ir.ParseInstruction(fmt.Sprintf("  %s = icmp %s i64 %s.wide, %d%s", u.inst.SSAName, u.inst.Pred, name,
					limit, dbgAttachment(u.inst)))
				continue
			}
			u.inst.ReplaceValue(v.Value, name)
		}
		insertAfter(fn, v.Value,
			fmt.Sprintf("  %s.in = %s %s %s to i64", name, clampOps[op].extend, v.Type, v.Value),
			fmt.Sprintf(`  %s.wide = call i64 asm "", "=r,0"(i64 %s.in)`, name, name),
			fmt.Sprintf("  %s = trunc %s i64 %s.wide to %s", name, clampOps[op].lossless, name, v.Type))
	}
}

// isNarrow reports whether typ is an integer type that llc keeps in the low bits of a register.
func isNarrow(typ string) bool {
	return typ == "i8" || typ == "i16"
}

// boundNarrow returns the narrow values that fn compares with constants, other than for equality, each once.
func boundNarrow(fn *ir.Function) []ir.Operand {
	var values []ir.Operand
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.Op != "icmp" || inst.Pred == "eq" || inst.Pred == "ne" || !isInteger(inst.Operands[1]) {
				continue
			}
			if v := inst.Operands[0]; isNarrow(v.Type) && ir.IsLocal(v.Value) && !slices.Contains(values, v) {
				values = append(values, v)
			}
		}
	}
	return values
}

// constantIn returns the constant that inst compares v with, extended to 64 bits as op, umin or smin, extends v, and
// whether inst is a comparison that the extension keeps.
func constantIn(inst *ir.Instruction, v ir.Operand, op string) (int64, bool) {
	if inst.Op != "icmp" || inst.Operands[0].Value != v.Value || inst.Pred != "eq" && inst.Pred != "ne" && inst.Pred[0] != op[0] {
		return 0, false
	}
	n, err := strconv.ParseInt(inst.Operands[1].Value, 10, 64)
	if op == "umin" {
		n &= int64(highest(v.Type)) //nolint:gosec // a mask
	}
	return n, err == nil
}

// insertAfter inserts lines, instructions with the debug location of v's definition, after it in fn: after every phi if it
// is one, and at the start of fn if v is a parameter.
func insertAfter(fn *ir.Function, v string, lines ...string) {
	block, at, dbg := fn.Blocks[0], 0, ""
	for _, b := range fn.Blocks {
		if i := slices.IndexFunc(b.Instructions, func(inst *ir.Instruction) bool { return inst.SSAName == v }); i >= 0 {
			block, at, dbg = b, i+1, dbgAttachment(b.Instructions[i])
			for b.Instructions[i].Op == "phi" && b.Instructions[at].Op == "phi" {
				at++
			}
		}
	}
	for i, line := range lines {
		block.Instructions = slices.Insert(block.Instructions, at+i, ir.ParseInstruction(line+dbg))
	}
}
