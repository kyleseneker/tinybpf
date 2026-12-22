package transform

import (
	"fmt"
	"io"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteUnreachableModule ends each panic path, a call to panicCallee, with a
// return of 0 from its program, strips @llvm.trap calls, and replaces any other
// unreachable terminator with a default ret for the enclosing function's return
// type; the BPF llc backend rejects all three. It fails if a panic path is left
// in a subprogram, which opt did not inline into a program: the subprogram
// could not end the program that called it.
func rewriteUnreachableModule(m *ir.Module, w io.Writer) error {
	var errs []error
	total, panics := 0, 0
	for _, fn := range m.Functions {
		n, p, first := rewriteUnreachableInFunction(fn)
		total += n
		panics += p
		if p > 0 && !isProgram(fn) {
			errs = append(errs, fmt.Errorf("function %s can panic, but it is not inlined into a program, so a panic "+
				"could not end the program%s", fn.Name, goLine(sourceLoc(m, first))))
		}
	}
	if len(errs) > 0 {
		return fail.WrapErrors(diag.StageOpt, errs,
			"a helper's callback and a function marked //export are not inlined, so check in them for what panics and "+
				"return instead, as if i >= uint64(len(a)) { return 1 } does before a[i]")
	}
	if panics > 0 && w != nil {
		fmt.Fprintf(w, "[opt-scrub] %d panic path(s) end their program with a return of 0\n", panics)
	}
	if other := total - panics; other > 0 && w != nil {
		fmt.Fprintf(w, "[opt-scrub] replaced %d unreachable terminator(s) with a default return\n", other)
	}
	return nil
}

// rewriteUnreachableInFunction removes panicCallee and @llvm.trap calls and
// replaces unreachable instructions with default ret instructions in fn's
// blocks. It returns the number of rewrites, how many were panic paths, and the
// first panic call.
func rewriteUnreachableInFunction(fn *ir.Function) (int, int, *ir.Instruction) {
	count, panics := 0, 0
	var first *ir.Instruction
	for _, block := range fn.Blocks {
		kept := block.Instructions[:0]
		for _, inst := range block.Instructions {
			if inst.CalleeName() == panicCallee {
				if panics == 0 {
					first = inst
				}
				panics++
				continue
			}
			if inst.CalleeName() == "llvm.trap" {
				count++
				continue
			}
			if inst.Op == "unreachable" {
				*inst = defaultRet(fn.RetType)
				count++
			}
			kept = append(kept, inst)
		}
		block.Instructions = kept
	}
	return count, panics, first
}

// defaultRet returns a ret instruction that returns the zero value of retType, a function's return type.
func defaultRet(retType string) ir.Instruction {
	if retType == "" || retType == "void" {
		return ir.Instruction{Op: "ret"}
	}
	return ir.Instruction{Op: "ret", Operands: []ir.Operand{{Type: retType, Value: "zeroinitializer"}}}
}
