package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// inlineAllocatorsModule inlines each function whose memory outlives its call, such as one that returns &point{x, y} or
// a function literal that uses its variables, into its callers, with LLVM's always-inline, which inlines the functions
// force-inline marked too. BPF has no heap: replace-alloc puts what a function allocates on its stack, where it lasts
// only until the function returns, so the memory must be a caller's that is still running, or the program's. It runs
// after the stages that mark CO-RE accesses, since inlining folds away the address of a struct's first field, by which
// they find one. It fails for a function that LLVM cannot inline: one marked noinline, a helper's callback, or one that
// calls itself.
func inlineAllocatorsModule(m *ir.Module, opt func(string, ...string) (string, error)) error {
	for last := ""; ; {
		outliving := outlivingAllocations(m)
		if len(outliving) == 0 {
			return nil
		}
		noInline := noInlineAttrRefs(m)
		for fn := range outliving {
			if !isNoInline(fn, noInline) {
				markAlwaysInline(fn)
			}
		}
		text := ir.Serialize(m)
		if text == last { // opt inlined none of them
			return outlivingErrors(m, outliving)
		}
		last = text
		// instsimplify makes the call to a function literal another function returned a call by name, once the other is
		// inlined.
		if err := optModule(m, opt, "-passes=function(instsimplify),always-inline"); err != nil {
			return err
		}
	}
}

// outlivingAllocation is an allocation whose memory is used after the function that makes it returns.
type outlivingAllocation struct {
	inst *ir.Instruction
	// certain is set if the function returns the memory's address, or stores it in memory of its caller's or a
	// variable, not only gives it to a function it calls through a value.
	certain bool
}

// outlivingAllocations returns the first allocation of each function of m that outlives it, by function, for those a
// function of m refers to. A program's memory lasts as long as anything does, and the verifier checks what a global
// function does with its own.
func outlivingAllocations(m *ir.Module) map[*ir.Function]outlivingAllocation {
	users, flows := functionUsers(m), newPointerFlows(m)
	outliving := make(map[*ir.Function]outlivingAllocation)
	for _, fn := range m.Functions {
		if isProgram(fn) || isGlobalFunc(fn) || len(users[fn.Name]) == 0 {
			continue
		}
		if a := outlivingAllocationOf(fn, flows.of(fn.Name)); a.inst != nil {
			outliving[fn] = a
		}
	}
	return outliving
}

// outlivingAllocationOf returns the first allocation of fn, whose flow is flow, that certainly outlives it, or else the
// first that may, or a zero value if none does.
func outlivingAllocationOf(fn *ir.Function, flow *pointerFlow) outlivingAllocation {
	kept := make(objectSet)
	for _, param := range fn.ParamList() {
		kept.add(flow.reach(flow.holds[ir.ParseOperand(param).Value]))
	}
	kept.add(flow.reach(flow.holds[resultObject]))
	kept.add(flow.reach(flow.holds[outsideObject]))
	given := flow.reach(flow.holds[unknownObject])
	var first outlivingAllocation
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			switch {
			case !isAllocation(inst):
			case kept[inst.SSAName]:
				return outlivingAllocation{inst, true}
			case given[inst.SSAName] && first.inst == nil:
				first.inst = inst
			}
		}
	}
	return first
}

// outlivingErrors returns an error for each function of m that has a certain allocation in outliving, which LLVM did not
// inline.
func outlivingErrors(m *ir.Module, outliving map[*ir.Function]outlivingAllocation) error {
	var errs []error
	for _, fn := range m.Functions {
		if a := outliving[fn]; a.certain {
			errs = append(errs, fmt.Errorf("function %s returns or stores the address of memory it allocates, which does "+
				"not outlive it%s", fn.Name, goLine(sourceLoc(m, a.inst))))
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, "BPF has no heap, so a function that returns or stores &v, or a "+
		"function literal that uses its variables, is inlined into its callers, whose memory v is then; that takes one "+
		"that is not marked //go:noinline, given to a helper as its callback, or recursive")
}
