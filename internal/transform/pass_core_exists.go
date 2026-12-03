package transform

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// reSSAValue extracts an SSA value token such as "%4" from IR operands.
var reSSAValue = regexp.MustCompile(`(%[\w.]+)`)

// rewriteCoreExistsModule converts bpfCoreFieldExists calls to BPF CO-RE
// intrinsics.
func rewriteCoreExistsModule(m *ir.Module) error {
	needField := false
	var errs []error
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		if rewriteCoreExistsInFunc(fn, &errs) {
			needField = true
		}
	}

	if err := diag.WrapErrors(diag.StageTransform, "core-exists", errs,
		"check bpfCore*Exists calls match the expected pattern"); err != nil {
		return err
	}

	addCoreExistsIntrinsics(m, needField)
	stripCoreExistsDeclsFromModule(m)
	return nil
}

// rewriteCoreExistsInFunc processes a single function for CO-RE exists rewrites,
// returning whether the field-info intrinsic is needed.
func rewriteCoreExistsInFunc(fn *ir.Function, errs *[]error) (needField bool) {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if inst.Kind == ir.InstCall && inst.Call != nil &&
				strings.HasPrefix(inst.Call.Callee, "@main.bpfCore") &&
				strings.HasSuffix(inst.Call.Callee, "Exists") {
				switch strings.TrimPrefix(inst.Call.Callee, "@main.") {
				case "bpfCoreFieldExists":
					if err := rewriteFieldExistsInst(fn, inst); err != nil {
						*errs = append(*errs, err)
						continue
					}
					needField = true
				case "bpfCoreTypeExists":
					// Its argument, the address of a value, carries no type: TinyGo allocates the value by size.
					*errs = append(*errs, fmt.Errorf("bpfCoreTypeExists cannot tell which type its argument points "+
						"to; use bpf.CoreTypeExists[T](), such as bpf.CoreTypeExists[bpfCoreTaskStruct]()"))
				}
			} else if inst.Kind == ir.InstOther &&
				strings.Contains(inst.Raw, "@main.bpfCore") &&
				strings.Contains(inst.Raw, "Exists") &&
				strings.Contains(inst.Raw, "call") {
				*errs = append(*errs, fmt.Errorf("bpfCore*Exists call does not match expected pattern: %s",
					strings.TrimSpace(inst.Raw)))
			}
		}
	}
	return needField
}

// addCoreExistsIntrinsics adds the LLVM intrinsic declaration that CO-RE exists rewrites need.
func addCoreExistsIntrinsics(m *ir.Module, needField bool) {
	if needField {
		addIntrinsicDeclToModule(m, "llvm.bpf.preserve.field.info", fieldInfoIntrinsicDecl)
	}
}

// rewriteFieldExistsInst rewrites a bpfCoreFieldExists call to a preserve.field.info intrinsic on its argument, which
// must be the address of a bpfCore struct's field: a relocated field access that the core-access pass made. Any other
// argument fails, since the relocation would not know which field it asks about.
func rewriteFieldExistsInst(fn *ir.Function, inst *ir.Instruction) error {
	args := stripTrailingUndef(inst.Call.Args)
	mat := reSSAValue.FindStringSubmatch(firstCommaArg(args))
	var def *ir.Instruction
	if mat != nil {
		def = findSSADef(fn.Blocks, mat[1])
	}
	if def == nil || def.Kind != ir.InstCall || def.Call == nil || def.Call.Callee != coreIntrinsicName {
		return fmt.Errorf("bpfCoreFieldExists needs the address of a field of a bpfCore struct read through a typed "+
			"pointer variable, such as bpfCoreFieldExists(unsafe.Pointer(&task.Tgid)): %s", strings.TrimSpace(inst.Raw))
	}
	inst.Call.Callee = "@llvm.bpf.preserve.field.info.p0"
	inst.Call.Args = fmt.Sprintf("ptr %s, i64 %d", mat[1], bpfFieldExists)
	inst.Modified = true
	fn.Modified = true
	return nil
}

// stripCoreExistsDeclsFromModule removes declarations for the now-rewritten bpfCore*Exists functions.
func stripCoreExistsDeclsFromModule(m *ir.Module) {
	for i := range m.Entries {
		e := &m.Entries[i]
		if e.Removed || e.Kind != ir.TopDeclare || e.Declare == nil {
			continue
		}
		if e.Declare.Name == "main.bpfCoreFieldExists" || e.Declare.Name == "main.bpfCoreTypeExists" {
			e.Removed = true
		}
	}
}
