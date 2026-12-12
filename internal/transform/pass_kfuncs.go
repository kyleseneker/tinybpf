package transform

import (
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
// (ptr undef), which the kfunc does not take and a kfunc of five parameters has no register for.
func stripKfuncPrefixModule(m *ir.Module) error {
	var renames []symbolRename
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		kind, goName := declOf(e.Declare.Name)
		if kind != kfuncDecl {
			continue
		}
		renames = append(renames, symbolRename{old: e.Declare.Name, new: kernelKfuncName(goName)})
		e.Declare.Params, _ = stripContextParam(e.Declare.Params)
	}
	errs := applyRenames(m, renames, "kfunc")
	applyKfuncRenames(m, renames)
	return fail.WrapErrors(diag.StageTransform, errs,
		"a kfunc is named for the kernel function it calls in the object: rename the other symbol")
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
