package transform

import (
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// kernelKfuncName translates a Go kfunc symbol like `main.bpfKfuncBpfTaskFromPid`
// to the kernel kfunc symbol `bpf_task_from_pid`. Callers pass the full Go
// symbol including the `main.` package prefix.
func kernelKfuncName(goName string) string {
	name := strings.TrimPrefix(goName, "main.")
	name = strings.TrimPrefix(name, "bpfKfunc")
	return camelToSnake(name)
}

// stripKfuncPrefixModule renames kfunc declarations and call sites from
// @main.bpfKfuncXxx to the kernel kfunc name (CamelCase -> snake_case), and
// strips the context pointer TinyGo appends to a Go function's parameters from
// each declaration and its calls' arguments (ptr undef), which the kfunc does
// not take and a kfunc of five parameters has no register for. The naming
// convention: a Go function `bpfKfuncBpfTaskFromPid` maps to the kernel kfunc
// `bpf_task_from_pid`.
func stripKfuncPrefixModule(m *ir.Module) error {
	var renames []symbolRename
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		if !strings.HasPrefix(e.Declare.Name, "main.bpfKfunc") {
			continue
		}
		renames = append(renames, symbolRename{old: e.Declare.Name, new: kernelKfuncName(e.Declare.Name)})
		e.Declare.Params = stripContextParam(e.Declare.Params)
		e.Declare.Modified = true
	}
	errs := applyRenames(m, renames, "kfunc")
	applyKfuncRenames(m, renames)
	return diag.WrapErrors(diag.StageTransform, "kfuncs", errs,
		"a kfunc is named for the kernel function it calls in the object: rename the other symbol")
}

// applyKfuncRenames strips the trailing TinyGo context pointer from kfunc call arguments.
func applyKfuncRenames(m *ir.Module, renames []symbolRename) {
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind != ir.InstCall || inst.Call == nil {
					continue
				}
				for _, r := range renames {
					if inst.CalleeName() == r.new {
						inst.Call.Args = stripTrailingUndef(inst.Call.Args)
						inst.Modified = true
					}
				}
			}
		}
	}
}

// stripContextParam removes the context pointer TinyGo appends to a Go function's parameters, the last, a ptr, from
// params, a declaration's parameter list.
func stripContextParam(params string) string {
	ps := ir.SplitOperands(params)
	if len(ps) == 0 || ps[len(ps)-1] != "ptr" && !strings.HasPrefix(ps[len(ps)-1], "ptr ") {
		return params
	}
	return strings.Join(ps[:len(ps)-1], ", ")
}
