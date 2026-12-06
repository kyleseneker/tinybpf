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
		extended := 0
		for _, block := range fn.Blocks {
			insts := make([]*ir.Instruction, 0, len(block.Instructions))
			for _, inst := range block.Instructions {
				insts = append(insts, inst)
				if inst.Kind == ir.InstCall && inst.Call != nil {
					helperID, err := rewriteHelperInst(inst, fn, defined)
					if err != nil {
						errs = append(errs, err)
					}
					if ext := signExtendResult(inst, helperID, extended); ext != nil {
						insts = append(insts, ext...)
						extended++
					}
				} else if inst.Kind == ir.InstOther && strings.Contains(inst.Raw, "call") &&
					(strings.Contains(inst.Raw, "@main.bpf") || strings.Contains(inst.Raw, `@"`+bpfPackage+".")) {
					// Parser couldn't parse this call — report as error
					errs = append(errs, fmt.Errorf("line references a BPF helper but does not match expected call pattern: %s",
						strings.TrimSpace(inst.Raw)))
				}
			}
			block.Instructions = insts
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

// rewriteHelperInst rewrites a call of a BPF helper declaration into an inttoptr-based kernel helper call, and returns
// the helper's ID, or 0 when inst does not call a helper.
func rewriteHelperInst(inst *ir.Instruction, fn *ir.Function, defined map[string]bool) (int64, error) {
	funcName, ok := helperName(inst.Call.Callee, defined)
	if !ok {
		return 0, nil
	}
	helperID, ok := helperIDsByKey[helperKey(funcName)]
	if !ok {
		return 0, unknownHelperErr(funcName)
	}
	args := stripTrailingUndef(inst.Call.Args)
	inst.Call.Callee = fmt.Sprintf("inttoptr (i64 %d to ptr)", helperID)
	inst.Call.Args = args
	inst.Modified = true
	fn.Modified = true
	return helperID, nil
}

// intResultHelpers are the helpers whose calls kernels before 6.4 replace with direct calls of a map operation that
// returns an int, which leaves the upper 32 bits of the result zero: an error such as -EEXIST is then a large positive
// number, and a check for it fails. Linux 6.4 made the operations return long (commit d7ba4cc900bf).
var intResultHelpers = map[int64]bool{
	2:   true, // map_update_elem
	3:   true, // map_delete_elem
	51:  true, // redirect_map
	87:  true, // map_push_elem
	88:  true, // map_pop_elem
	89:  true, // map_peek_elem
	164: true, // for_each_map_elem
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
	inst.Modified = true
	return []*ir.Instruction{
		{SSAName: low, Kind: ir.InstOther, Raw: fmt.Sprintf("  %s = trunc i64 %s to i32", low, raw)},
		{SSAName: result, Kind: ir.InstOther, Raw: fmt.Sprintf("  %s = sext i32 %s to i64", result, low)},
	}
}

// unknownHelperErr returns an error for an unrecognized BPF helper, with a suggestion if possible.
func unknownHelperErr(name string) error {
	if suggestion := closestHelper(name); suggestion != "" {
		return fmt.Errorf("unknown BPF helper %q (did you mean %q?)", name, suggestion)
	}
	return fmt.Errorf("unknown BPF helper %q", name)
}
