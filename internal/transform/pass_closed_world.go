package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// unclaimedCallHint is the hint for calls to functions without a body that no pass recognized.
const unclaimedCallHint = "a function without a body must be a helper of the bpf package " +
	"(github.com/kyleseneker/tinybpf/bpf), such as bpf.MapLookupElem, or a kfunc, declared as bpfKfunc plus the " +
	"kfunc's name in camel case, such as bpfKfuncBpfTaskFromPid for bpf_task_from_pid: check the name for a typo"

// closedWorldModule fails the build for what the transform passes left that none of them recognized, which would
// otherwise reach llc as ordinary IR and fail at load: a call to a function without a body that is not a helper, a
// kfunc, or an LLVM intrinsic, which a loader would look up as a kfunc.
func closedWorldModule(m *ir.Module) error {
	return diag.WrapErrors(diag.StageTransform, "closed-world", unclaimedCalls(m), unclaimedCallHint)
}

// unclaimedCalls returns an error for each function without a body that the program calls and no pass claimed:
// rewrite-helpers turned the calls of helpers into calls by number, kfuncs are named bpfKfunc, and the panics pass's
// callee and LLVM intrinsics stay declarations llc knows.
func unclaimedCalls(m *ir.Module) []error {
	defined := make(map[string]bool, len(m.Functions))
	for _, fn := range m.Functions {
		if !fn.Removed {
			defined[fn.Name] = true
		}
	}
	metaByID := metadataByID(m)
	var errs []error
	reported := make(map[string]bool)
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				name, ok := calleeName(inst)
				if !ok || defined[name] || reported[name] || isClaimedDeclaration(name) {
					continue
				}
				reported[name] = true
				errs = append(errs, fmt.Errorf("%s has no body, and is not a BPF helper, a kfunc, or an LLVM "+
					"intrinsic%s", strings.TrimPrefix(name, "main."), inParens(sourceLoc(metaByID, inst.Raw))))
			}
		}
	}
	return errs
}

// calleeName returns the name of the function inst calls directly, or false if inst is not a direct call.
func calleeName(inst *ir.Instruction) (string, bool) {
	if inst.Kind != ir.InstCall || inst.Call == nil || !strings.HasPrefix(inst.Call.Callee, "@") {
		return "", false
	}
	mat := reGlobalRef.FindStringSubmatch(inst.Call.Callee)
	if mat == nil {
		return "", false
	}
	return mat[1] + mat[2], true
}

// isClaimedDeclaration reports whether a call to the declaration named name is one llc and the loader know: an LLVM
// intrinsic, the panics pass's callee, which the post-opt passes remove, or a kfunc, which finalize renames.
func isClaimedDeclaration(name string) bool {
	return strings.HasPrefix(name, "llvm.") || name == panicCallee || strings.HasPrefix(name, "main.bpfKfunc")
}
