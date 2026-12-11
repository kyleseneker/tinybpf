package transform

import (
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// panicCallee is the function a panic path calls once the panics pass rewrites it. It is opaque and noreturn, so opt
// keeps the branch that leads to it; a path that ended in a bare unreachable would be undefined behavior, which opt
// deletes along with the check that guards it, such as a bounds check or the condition of an explicit panic.
const panicCallee = "tinybpf.panic"

// panicDeclare declares panicCallee. cold tells opt the path is rarely taken.
const panicDeclare = "declare void @tinybpf.panic() noreturn nounwind cold"

// panicsModule rewrites each panic path, a call to a TinyGo runtime panic function or to abort before unreachable,
// to call panicCallee, which the post-opt pass turns into a return of 0 from the program: a panic, including an
// index out of range or a division by zero, ends the program. force-inline, after it, inlines each subprogram that
// can panic into the programs that call it, since a subprogram cannot end the program that called it.
//
// Nil checks are the exception. Their panic calls are removed and the unreachable left, so opt assumes the pointer
// is not nil and deletes the check, as C has none: the verifier already rejects dereferencing a pointer it cannot
// prove is not nil, such as a map lookup's result, and computing a field's address from a kernel pointer for
// bpf_probe_read_kernel must not end the program, which could leave a reference such as a reserved ring buffer
// record unreleased.
func panicsModule(m *ir.Module) {
	total := 0
	for _, fn := range m.Functions {
		total += rewritePanicPaths(fn)
	}
	if total > 0 {
		m.AddDeclaration(panicDeclare)
	}
}

// rewritePanicPaths replaces fn's panic calls with calls to panicCallee, at their debug locations, returning how many
// it replaced.
func rewritePanicPaths(fn *ir.Function) int {
	count := 0
	for _, block := range fn.Blocks {
		kept := block.Instructions[:0]
		for i, inst := range block.Instructions {
			switch {
			case isRuntimePanicCall(block.Instructions, i) && inst.CalleeName() == nilPanicCallee:
				continue
			case inst.CalleeName() == "abort" || isRuntimePanicCall(block.Instructions, i):
				count++
				inst = ir.ParseInstruction("  call void " + ir.Ref(panicCallee) + "()" + dbgAttachment(inst))
			}
			kept = append(kept, inst)
		}
		block.Instructions = kept
	}
	return count
}

// nilPanicCallee is the TinyGo runtime function a failed nil check calls.
const nilPanicCallee = "runtime.nilPanic"

// isRuntimePanicCall reports whether insts[i] is a runtime call followed by `unreachable` (a panic path).
func isRuntimePanicCall(insts []*ir.Instruction, i int) bool {
	inst := insts[i]
	if inst.Kind != ir.InstCall || inst.Call == nil {
		return false
	}
	if !strings.HasPrefix(inst.CalleeName(), "runtime.") {
		return false
	}
	for _, next := range insts[i+1:] {
		s := strings.TrimSpace(next.Raw)
		if strings.HasPrefix(s, "#dbg_") || s == "" {
			continue
		}
		return isUnreachable(next)
	}
	return false
}

// noInlineAttrRefs returns the attribute group references, such as "#3", whose groups contain noinline or optnone.
func noInlineAttrRefs(m *ir.Module) map[string]bool {
	refs := map[string]bool{}
	for _, ag := range m.AttrGroups {
		if hasAttr(ag.Body, "noinline") || hasAttr(ag.Body, "optnone") {
			refs["#"+ag.ID] = true
		}
	}
	return refs
}

// atoiOrZero returns s as an int, or 0 if it is not a decimal number.
func atoiOrZero(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}
