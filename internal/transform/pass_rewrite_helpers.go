package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteHelpersModule replaces Go-style BPF helper calls with inttoptr-based kernel helper calls.
func rewriteHelpersModule(m *ir.Module) error {
	defined := make(map[string]bool, len(m.Functions))
	for _, fn := range m.Functions {
		defined[fn.Name] = true
	}
	var errs []error
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				if inst.Kind == ir.InstCall && inst.Call != nil {
					if err := rewriteHelperInst(inst, fn, defined); err != nil {
						errs = append(errs, err)
					}
				} else if inst.Kind == ir.InstOther && strings.Contains(inst.Raw, "call") &&
					(strings.Contains(inst.Raw, "@main.bpf") || strings.Contains(inst.Raw, `@"`+bpfPackage+".")) {
					// Parser couldn't parse this call — report as error
					errs = append(errs, fmt.Errorf("line references a BPF helper but does not match expected call pattern: %s",
						strings.TrimSpace(inst.Raw)))
				}
			}
		}
	}
	return diag.WrapErrors(diag.StageTransform, "rewrite-helpers", errs,
		"check that helper names match kernel BPF helpers")
}

// helperName returns the name to look a call's callee up by, "main.bpfXxx", when it is a BPF helper: a function
// without a body named bpfXxx in package main, other than a CO-RE intrinsic or kfunc, or an exported one in the bpf
// package. The bpf package's unexported functions without a body, such as coreTypeInfo, are markers other passes
// replace.
func helperName(callee string, defined map[string]bool) (string, bool) {
	name := strings.Trim(strings.TrimPrefix(callee, "@"), `"`)
	if defined[name] {
		return "", false
	}
	if rest, ok := strings.CutPrefix(name, bpfPackage+"."); ok {
		if rest == "" || rest[0] < 'A' || rest[0] > 'Z' {
			return "", false
		}
		return "main.bpf" + rest, true
	}
	if strings.HasPrefix(name, "main.bpf") && !strings.HasPrefix(name, "main.bpfCore") &&
		!strings.HasPrefix(name, "main.bpfKfunc") {
		return name, true
	}
	return "", false
}

// rewriteHelperInst rewrites a call of a BPF helper declaration into an inttoptr-based kernel helper call.
func rewriteHelperInst(inst *ir.Instruction, fn *ir.Function, defined map[string]bool) error {
	funcName, ok := helperName(inst.Call.Callee, defined)
	if !ok {
		return nil
	}
	helperID, ok := helperIDsByKey[helperKey(funcName)]
	if !ok {
		return unknownHelperErr(funcName)
	}
	args := stripTrailingUndef(inst.Call.Args)
	inst.Call.Callee = fmt.Sprintf("inttoptr (i64 %d to ptr)", helperID)
	inst.Call.Args = args
	inst.Modified = true
	fn.Modified = true
	return nil
}

// unknownHelperErr returns an error for an unrecognized BPF helper, with a suggestion if possible.
func unknownHelperErr(name string) error {
	if suggestion := closestHelper(name); suggestion != "" {
		return fmt.Errorf("unknown BPF helper %q (did you mean %q?)", name, suggestion)
	}
	return fmt.Errorf("unknown BPF helper %q", name)
}
