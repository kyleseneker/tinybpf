package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteHelpersModule replaces Go-style BPF helper calls with inttoptr-based kernel helper calls.
func rewriteHelpersModule(m *ir.Module) error {
	defined := m.FunctionsByName()
	var errs []error
	for _, fn := range m.Functions {
		extended := 0
		for _, block := range fn.Blocks {
			insts := make([]*ir.Instruction, 0, len(block.Instructions))
			for _, inst := range block.Instructions {
				insts = append(insts, inst)
				if inst.Call != nil {
					helperID, err := rewriteHelperInst(m, inst, defined)
					if err != nil {
						errs = append(errs, err)
					}
					if ext := signExtendResult(inst, helperID, extended); ext != nil {
						insts = append(insts, ext...)
						extended++
					}
				}
			}
			block.Instructions = insts
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs,
		"check that helper names match kernel BPF helpers")
}

// helperName returns the Go name of the helper that a call's callee, the function named name, calls, such as
// bpfMapLookupElem, when it is one: a function without a body that declOf takes to be a helper.
func helperName(name string, defined map[string]*ir.Function) (string, bool) {
	if defined[name] != nil {
		return "", false
	}
	kind, goName := declOf(name)
	return goName, kind == helperDecl
}

// rewriteHelperInst rewrites inst, a call of m, when it calls a BPF helper declaration, into an inttoptr-based kernel
// helper call, and returns the helper's ID, or 0 when inst does not call a helper.
func rewriteHelperInst(m *ir.Module, inst *ir.Instruction, defined map[string]*ir.Function) (int64, error) {
	funcName, ok := helperName(inst.CalleeName(), defined)
	if !ok {
		return 0, nil
	}
	helperID, ok := helperIDs[helperKey(funcName)]
	if !ok {
		return 0, unknownHelperErr(funcName, sourceLoc(m, inst))
	}
	args := stripContextArg(inst.Call.Args)
	inst.Call.Callee, inst.Call.Indirect = helperCallee(helperID), true
	inst.Call.Args = args
	if helperID == tailCallHelper {
		inst.Call.Attrs = strings.TrimSpace("nomerge " + inst.Call.Attrs)
	}
	return helperID, nil
}

// tailCallHelper is the ID of bpf_tail_call. opt must not merge its calls, such as those of a switch's cases, into one
// with a variable index or map: the kernel compiles one with constants to a direct jump, as C's bpf_tail_call_static
// asks for.
const tailCallHelper = 12

// intResultHelpers are the helpers whose calls kernels replace with code that leaves the upper 32 bits of the result
// zero: an error such as -EEXIST is then a large positive number, and a check for it fails. Every kernel does so for
// bpf_loop, and those before 6.4 for the others, with direct calls of a map operation that returns an int, which Linux
// 6.4 made a long (commit d7ba4cc900bf).
var intResultHelpers = map[int64]bool{
	2:   true, // map_update_elem
	3:   true, // map_delete_elem
	51:  true, // redirect_map
	87:  true, // map_push_elem
	88:  true, // map_pop_elem
	89:  true, // map_peek_elem
	164: true, // for_each_map_elem
	181: true, // loop
}

// signExtendResult returns nil unless inst calls one of intResultHelpers, helperID, and uses its result. Then it
// renames the result, as the n-th of its function to sign-extend, and returns the instructions that define its old
// name as its lower 32 bits sign-extended, which are the whole result on every kernel. The call gets a new name since
// LLVM requires unnamed values, such as %5, to be numbered in the order they are defined.
func signExtendResult(inst *ir.Instruction, helperID int64, n int) []*ir.Instruction {
	if !intResultHelpers[helperID] || inst.SSAName == "" || inst.Call.RetType != "i64" {
		return nil
	}
	result := inst.SSAName
	raw := fmt.Sprintf("%%helper.%d", n)
	low := raw + ".lo"
	inst.SSAName = raw
	return []*ir.Instruction{
		ir.ParseInstruction(fmt.Sprintf("  %s = trunc i64 %s to i32", low, raw)),
		ir.ParseInstruction(fmt.Sprintf("  %s = sext i32 %s to i64", result, low)),
	}
}

// unknownHelperErr returns an error for name, an unknown BPF helper called at Go line loc, with a suggestion if
// possible.
func unknownHelperErr(name, loc string) error {
	if suggestion := closestHelper(name); suggestion != "" {
		return fmt.Errorf("unknown BPF helper %s%s; did you mean %s?", name, goLine(loc), suggestion)
	}
	return fmt.Errorf("unknown BPF helper %s%s", name, goLine(loc))
}
