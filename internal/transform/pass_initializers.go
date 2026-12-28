package transform

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// initializersHint is the hint for package variables that would be set when the program starts.
const initializersHint = "TinyGo computes a package's variables at build time only if it can compute all of them, " +
	"and otherwise sets them all when the program starts, which a BPF program never does. An initializer that calls " +
	"a BPF helper or computes with an address, such as uintptr(unsafe.Pointer(&x)), defers its whole package: give " +
	"the variables values TinyGo can compute, or compute them in the program"

// initializersModule fails the build when runtime.initAll still sets package main's variables, naming each at its Go
// line. TinyGo leaves there the initializers it could not run at build time, and extract-programs removes
// runtime.initAll, so the variables would read zero. It adds to startup, for unsupported to report where the program uses
// one, each variable that is set there, as true, and each that may be, as false: importing time for its constants uses
// none. A helper, or an initializer of main, that is called there and sets no variable of main fails too, as the call
// would not happen.
func initializersModule(m *ir.Module, startup map[string]bool) error {
	initAll := m.FunctionsByName()["runtime.initAll"]
	if initAll == nil {
		return nil
	}
	code, globals := startupCode(m, initAll), m.GlobalsByName()
	var errs []error
	runsMain := false
	for _, fn := range code {
		pkg, _ := symbolPackage(fn.Name)
		runsMain = runsMain || pkg == "main"
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if g := storedGlobal(fn, inst); isVariable(globals[g]) && !startup[g] {
					startup[g] = true
					if isMainVariable(g) {
						errs = append(errs, fmt.Errorf("setting %s when the program starts is not supported in BPF programs%s",
							goVarName(g), goLine(globalLoc(m, globals[g]))))
					}
				}
			}
		}
	}
	for g := range exposedVariables(m, code) {
		runsMain = runsMain || isMainVariable(g)
		if !startup[g] {
			startup[g] = false
		}
	}
	addReferrers(startup, m.Globals)
	if len(errs) == 0 {
		errs = helperCalls(code)
	}
	if len(errs) == 0 && runsMain {
		errs = append(errs, errors.New("package main's initializers, which run when the program starts, are not "+
			"supported in BPF programs"))
	}
	return fail.WrapErrors(diag.StageTransform, errs, initializersHint)
}

// helperCalls returns an error for each helper and kfunc that code, the functions that run when the program starts, calls.
func helperCalls(code []*ir.Function) []error {
	var errs []error
	called := make(map[string]bool)
	for _, fn := range code {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				callee := inst.CalleeName()
				if kind, _ := declOf(callee); (kind == helperDecl || kind == kfuncDecl) && !called[callee] {
					called[callee] = true
					errs = append(errs, fmt.Errorf("calling %s when the program starts is not supported in BPF programs",
						goVarName(callee)))
				}
			}
		}
	}
	return errs
}

// startupCode returns the functions of m that run once root does: root, and those it calls, directly or not, in the order
// it reaches them. If one calls a function through a value, such as a closure, they include each function that they, or
// the variables they use, refer to.
func startupCode(m *ir.Module, root *ir.Function) []*ir.Function {
	funcs, globals := m.FunctionsByName(), m.GlobalsByName()
	var code, todo []*ir.Function
	runs := make(map[string]bool)
	run := func(name string) {
		if fn := funcs[name]; fn != nil && !runs[name] {
			runs[name] = true
			code, todo = append(code, fn), append(todo, fn)
		}
	}
	var referred []string
	isReferred := make(map[string]bool)
	var refer func(text string)
	refer = func(text string) {
		for _, name := range ir.GlobalRefs(text) {
			if isReferred[name] {
				continue
			}
			isReferred[name] = true
			referred = append(referred, name)
			if g := globals[name]; g != nil {
				refer(g.Initializer)
			}
		}
	}
	callsValue := false
	for run(root.Name); len(todo) > 0; {
		fn := todo[0]
		todo = todo[1:]
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.DebugRecord() {
					continue
				}
				run(inst.CalleeName())
				refer(inst.String())
				callsValue = callsValue || inst.Call != nil && inst.Call.Indirect
			}
		}
		if callsValue {
			for _, name := range referred {
				run(name)
			}
		}
	}
	return code
}

// exposedVariables returns the variables of m that code, functions of m, may set: those through whose address one may
// write, and those whose address the initial value of a variable that one uses leads to.
func exposedVariables(m *ir.Module, code []*ir.Function) map[string]bool {
	globals, writes := m.GlobalsByName(), newMemoryWrites(m)
	exposed, followed := make(map[string]bool), make(map[string]bool)
	var follow func(name string)
	follow = func(name string) {
		if globals[name] == nil || followed[name] {
			return
		}
		followed[name] = true
		for _, ref := range ir.GlobalRefs(globals[name].Initializer) {
			if isVariable(globals[ref]) {
				exposed[ref] = true
			}
			follow(ref)
		}
	}
	for _, fn := range code {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.DebugRecord() {
					continue
				}
				for _, name := range ir.GlobalRefs(inst.String()) {
					mayWrite := writes.mayWriteThrough(fn, inst)
					if mayWrite && isVariable(globals[name]) {
						exposed[name] = true
					}
					if mayWrite || inst.Op != "call" && inst.Op != "icmp" {
						follow(name)
					}
				}
			}
		}
	}
	return exposed
}

// addReferrers adds to startup, as false, each of globals whose initial value leads to a variable of startup, such as a
// slice whose elements the start of the program sets.
func addReferrers(startup map[string]bool, globals []*ir.Global) {
	for added := true; added; {
		added = false
		for _, g := range globals {
			if _, ok := startup[g.Name]; ok {
				continue
			}
			if slices.ContainsFunc(ir.GlobalRefs(g.Initializer), func(ref string) bool { _, ok := startup[ref]; return ok }) {
				startup[g.Name] = false
				added = true
			}
		}
	}
}

// isVariable reports whether g is a variable, or data that one points to, of a package other than TinyGo's runtime, whose
// variables extract-programs removes.
func isVariable(g *ir.Global) bool {
	return g != nil && !strings.Contains(g.Linkage, "constant") && !isRuntimeSymbol(g.Name)
}

// storedGlobal returns the global that inst, an instruction of fn, stores to, directly or through getelementptrs, or
// "" if inst is not a store or stores elsewhere, such as to a local variable.
func storedGlobal(fn *ir.Function, inst *ir.Instruction) string {
	ptr := storePointer(inst)
	for range 64 {
		switch {
		case strings.HasPrefix(ptr, "@"), strings.HasPrefix(ptr, "getelementptr"):
			if refs := ir.GlobalRefs(ptr); len(refs) > 0 {
				return refs[0]
			}
			return ""
		case ir.IsLocal(ptr):
			def := findSSADef(fn.Blocks, ptr)
			if def == nil || def.Op != "getelementptr" {
				return ""
			}
			ptr = def.Operands[0].Value
		default:
			return ""
		}
	}
	return ""
}

// storePointer returns the pointer operand of inst, such as "@main.x" or "%3", or "" if inst is not a store.
func storePointer(inst *ir.Instruction) string {
	if inst.Op != "store" || inst.Operands[1].Type != "ptr" {
		return ""
	}
	return inst.Operands[1].Value
}
