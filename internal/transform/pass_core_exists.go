package transform

import (
	"fmt"
	"strconv"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// rewriteCoreExistsModule converts bpfCoreFieldExists calls to BPF CO-RE
// intrinsics.
func rewriteCoreExistsModule(m *ir.Module) error {
	needField := false
	var errs []error
	for _, fn := range m.Functions {
		if rewriteCoreExistsInFunc(m, fn, &errs) {
			needField = true
		}
	}

	if err := fail.WrapErrors(diag.StageTransform, errs, ""); err != nil {
		return err
	}

	addCoreExistsIntrinsics(m, needField)
	return nil
}

// rewriteCoreExistsInFunc processes fn, a function of m, for CO-RE exists rewrites, returning whether the field-info
// intrinsic is needed.
func rewriteCoreExistsInFunc(m *ir.Module, fn *ir.Function, errs *[]error) (needField bool) {
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			if kind, goName := declOf(inst.CalleeName()); kind == coreDecl {
				switch goName {
				case "bpfCoreFieldExists":
					if err := rewriteFieldExistsInst(m, fn, inst); err != nil {
						*errs = append(*errs, err)
						continue
					}
					needField = true
				case "bpfCoreTypeExists":
					// Its argument, the address of a value, carries no type: TinyGo allocates the value by size.
					*errs = append(*errs, fmt.Errorf("bpfCoreTypeExists cannot tell which type its argument points "+
						"to%s; use bpf.CoreTypeExists[T](), such as bpf.CoreTypeExists[bpfCoreTaskStruct]()",
						goLine(sourceLoc(m, inst))))
				}
			}
		}
	}
	return needField
}

// addCoreExistsIntrinsics adds the LLVM intrinsic declaration that CO-RE exists rewrites need.
func addCoreExistsIntrinsics(m *ir.Module, needField bool) {
	if needField {
		m.AddDeclaration(fieldInfoIntrinsicDecl)
	}
}

// rewriteFieldExistsInst rewrites inst, a bpfCoreFieldExists call in fn, a function of m, to a preserve.field.info
// intrinsic on its argument, which must be the address of a bpfCore struct's field: a relocated field access that the
// core-access pass made. Any other argument fails, since the relocation would not know which field it asks about.
func rewriteFieldExistsInst(m *ir.Module, fn *ir.Function, inst *ir.Instruction) error {
	ref := inst.Call.Arg(0).Value
	var def *ir.Instruction
	if ir.IsLocal(ref) {
		def = findSSADef(fn.Blocks, ref)
	}
	if def == nil || def.CalleeName() != coreIntrinsicName {
		return fmt.Errorf("bpfCoreFieldExists needs the address of a field of a bpfCore struct read through a typed "+
			"pointer variable%s; pass one, such as unsafe.Pointer(&task.Tgid)", goLine(sourceLoc(m, inst)))
	}
	inst.Call.Callee = "llvm.bpf.preserve.field.info.p0"
	inst.Call.Args = []ir.Operand{{Type: "ptr", Value: ref}, {Type: "i64", Value: strconv.Itoa(bpfFieldExists)}}
	return nil
}
