package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// inlineAsmModule replaces each call to a function of the bpf package that is a macro of inline asm in C with that asm:
// bpf.CanLoop, libbpf's can_loop, and bpf.BarrierVar, its barrier_var.
func inlineAsmModule(m *ir.Module) error {
	n := 0
	errs := rewriteBPFCalls(m, map[string]callRewrite{
		"CanLoop": func(inst *ir.Instruction) ([]*ir.Instruction, error) {
			n++
			return canLoopAsm(inst, n), nil
		},
		"BarrierVar": func(inst *ir.Instruction) ([]*ir.Instruction, error) {
			n++
			return barrierVarAsm(m, inst, n)
		},
	})
	return fail.WrapErrors(diag.StageTransform, errs, "")
}

// canLoopAsm returns the instructions that replace inst, the n-th call the stage replaces, to bpf.CanLoop: may_goto, which jumps once the
// program has looped as often as the kernel lets it, over the one that makes the result true.
func canLoopAsm(inst *ir.Instruction, n int) []*ir.Instruction {
	dbg := dbgAttachment(inst)
	return []*ir.Instruction{
		ir.ParseInstruction(fmt.Sprintf(`  %%can_loop.%d = call i64 asm sideeffect "$0 = 0\0Amay_goto +1\0A$0 = 1", "=r"() nounwind%s`,
			n, dbg)),
		ir.ParseInstruction(fmt.Sprintf("  %s = icmp ne i64 %%can_loop.%d, 0%s", inst.SSAName, n, dbg)),
	}
}

// barrierVarAsm returns the instructions that replace inst, the n-th call the stage replaces, to bpf.BarrierVar: an
// empty asm that gives back its operand, of which opt then knows nothing. The operand of a narrower integer is the 64 bits it is
// extended to, which every BPF CPU version compares, and from which the verifier learns the value's bounds.
func barrierVarAsm(m *ir.Module, inst *ir.Instruction, n int) ([]*ir.Instruction, error) {
	args, typ, dbg := stripContextArg(inst.Call.Args), inst.Call.RetType, dbgAttachment(inst)
	if len(args) != 1 || args[0].Type != typ || typ != "ptr" && intBits(typ) < 8 {
		return nil, fmt.Errorf("bpf.BarrierVar needs an integer or a pointer%s", goLine(sourceLoc(m, inst)))
	}
	const asm = `  %s = call %s asm sideeffect "", "=r,0"(%s %s) nounwind%s`
	if typ == "ptr" || typ == "i64" {
		return []*ir.Instruction{ir.ParseInstruction(fmt.Sprintf(asm, inst.SSAName, typ, typ, args[0].Value, dbg))}, nil
	}
	temp := fmt.Sprintf("%%barrier_var.%d", n)
	return []*ir.Instruction{
		ir.ParseInstruction(fmt.Sprintf("  %s.in = zext %s %s to i64%s", temp, typ, args[0].Value, dbg)),
		ir.ParseInstruction(fmt.Sprintf(asm, temp+".out", "i64", "i64", temp+".in", dbg)),
		ir.ParseInstruction(fmt.Sprintf("  %s = trunc nuw i64 %s.out to %s%s", inst.SSAName, temp, typ, dbg)),
	}, nil
}
