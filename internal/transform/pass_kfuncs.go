package transform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kernelKfuncName returns the kernel name of the kfunc whose Go name is goName: bpf_task_from_pid for
// bpfKfuncBpfTaskFromPid.
func kernelKfuncName(goName string) string {
	return camelToSnake(strings.TrimPrefix(goName, "bpfKfunc"))
}

// stripKfuncPrefixModule renames each kfunc declaration, bpfKfunc plus the kfunc's name in camel case in any package
// of the program, and its calls, to the kernel function's name: bpfKfuncBpfTaskFromPid to bpf_task_from_pid. It strips
// the context pointer TinyGo appends to a Go function's parameters from each declaration and its calls' arguments
// (ptr undef), which the kfunc does not take and a kfunc of five parameters has no register for. It puts each in
// .ksyms, as C's __ksym does, where llc lists its prototype, which Describe gave it, in the object's BTF.
func stripKfuncPrefixModule(m *ir.Module) error {
	mergeKfuncs(m)
	var renames []symbolRename
	var errs []error
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		kind, goName := declOf(e.Declare.Name)
		if kind != kfuncDecl {
			continue
		}
		if e.Declare.Metadata.Get("dbg") == "" {
			errs = append(errs, fmt.Errorf("kfunc %s has no prototype, by which loaders match it to the kernel's",
				goName))
			continue
		}
		renames = append(renames, symbolRename{old: e.Declare.Name, new: kernelKfuncName(goName)})
		e.Declare.Params, _ = stripContextParam(e.Declare.Params)
		e.Declare.Section = ".ksyms"
	}
	if err := fail.WrapErrors(diag.StageTransform, errs, "tinybpf build gives each kfunc the prototype of its Go "+
		"declaration; IR built otherwise must describe each kfunc with debug info, as clang does"); err != nil {
		return err
	}
	errs = applyRenames(m, renames, "kfunc")
	applyKfuncRenames(m, renames)
	return fail.WrapErrors(diag.StageTransform, errs,
		"a kfunc is named for the kernel function it calls in the object: rename the other symbol, or declare the "+
			"kfunc with the same types in each package")
}

// mergeKfuncs leaves one declaration of each kfunc that several packages of the program declare with the same types, as
// C's headers can: the first, which is weak, as ksym-exists makes a kfunc, if any of them is.
func mergeKfuncs(m *ir.Module) {
	first := make(map[string]*ir.Declare) // the first declaration, by the kfunc's name and the types it is declared with
	merged := make(map[string]string)     // the first declaration's name, by each later one's
	m.Entries = slices.DeleteFunc(m.Entries, func(e ir.TopLevelEntry) bool {
		if e.Declare == nil {
			return false
		}
		kind, goName := declOf(e.Declare.Name)
		if kind != kfuncDecl {
			return false
		}
		key := kernelKfuncName(goName) + " " + e.Declare.RetType
		for _, param := range ir.SplitOperands(e.Declare.Params) {
			key += " " + ir.ParseOperand(param).Type
		}
		if first[key] == nil {
			first[key] = e.Declare
			return false
		}
		merged[e.Declare.Name] = first[key].Name
		if strings.HasPrefix(e.Declare.RetAttrs, "extern_weak") {
			first[key].RetAttrs = e.Declare.RetAttrs
		}
		return true
	})
	if len(merged) == 0 {
		return
	}
	for _, fn := range m.Functions {
		renameInFunction(fn, merged)
	}
}

// applyKfuncRenames strips the trailing TinyGo context pointer from kfunc call arguments.
func applyKfuncRenames(m *ir.Module, renames []symbolRename) {
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Call == nil {
					continue
				}
				for _, r := range renames {
					if inst.CalleeName() == r.new {
						inst.Call.Args = stripContextArg(inst.Call.Args)
					}
				}
			}
		}
	}
}
