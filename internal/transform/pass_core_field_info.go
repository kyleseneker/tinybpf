package transform

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// fieldInfoKinds are the bpf package's CO-RE field checks, by name, with the kind of llvm.bpf.preserve.field.info each
// is, as clang's bpf_core_field_offset, bpf_core_field_size, and bpf_core_field_exists are.
var fieldInfoKinds = map[string]int{"CoreFieldOffset": 0, "CoreFieldSize": 1, "CoreFieldExists": 2}

// rewriteCoreFieldInfoModule replaces each call to a CO-RE field check, such as bpf.CoreFieldExists, with
// llvm.bpf.preserve.field.info on its argument, as clang does. It returns an error for each function the program
// declares as a CO-RE check, since the checks are the bpf package's.
func rewriteCoreFieldInfoModule(m *ir.Module) error {
	var errs []error
	used := false
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				kind, goName := declOf(inst.CalleeName())
				if kind != coreDecl {
					continue
				}
				if strings.HasPrefix(goName, "bpfCore") {
					errs = append(errs, fmt.Errorf("%s has no body, and the CO-RE checks are the bpf package's%s; call "+
						"one, such as bpf.CoreFieldExists", goName, goLine(sourceLoc(m, inst))))
					continue
				}
				info, ok := fieldInfoKinds[goName]
				if !ok {
					continue
				}
				if err := rewriteFieldInfoInst(m, fn, inst, goName, info); err != nil {
					errs = append(errs, err)
					continue
				}
				used = true
			}
		}
	}
	if used {
		m.AddDeclaration(fieldInfoIntrinsicDecl)
	}
	return fail.WrapErrors(diag.StageTransform, errs, "")
}

// rewriteFieldInfoInst rewrites inst, a call in fn, a function of m, to the bpf package's CO-RE field check name, to
// llvm.bpf.preserve.field.info of kind info on its argument, which must be the address of a bpfCore struct's field: a
// relocated field access that the core-access pass made. Any other argument fails, since the relocation would not know
// which field it asks about.
func rewriteFieldInfoInst(m *ir.Module, fn *ir.Function, inst *ir.Instruction, name string, info int) error {
	ref := inst.Call.Arg(0).Value
	var def *ir.Instruction
	if ir.IsLocal(ref) {
		def = findSSADef(fn.Blocks, ref)
	}
	if def == nil || def.CalleeName() != coreIntrinsicName {
		return fmt.Errorf("bpf.%s needs the address of a field of a bpfCore struct read through a typed pointer "+
			"variable%s; pass one, such as unsafe.Pointer(&task.Tgid)", name, goLine(sourceLoc(m, inst)))
	}
	inst.Call.Callee = "llvm.bpf.preserve.field.info.p0"
	inst.Call.Args = []ir.Operand{{Type: "ptr", Value: ref}, {Type: "i64", Value: strconv.Itoa(info)}}
	return nil
}
