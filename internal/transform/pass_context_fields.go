package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// contextMark marks a pointer whose fields LLVM must keep reading and writing at constant offsets.
const (
	contextMark     = "llvm.preserve.static.offset"
	contextMarkDecl = "declare ptr @" + contextMark + "(ptr)"
)

// contextFieldsModule marks each pointer to a program's context whose fields the program, or a function it calls,
// uses, as clang marks one to a C struct with preserve_static_offset. The verifier allows only an access at a constant
// offset from the context itself, and LLVM would merge the accesses of two branches into one, through a pointer that
// each branch sets.
func contextFieldsModule(m *ir.Module) {
	params := contextParams(m)
	structs := contextStructs(m, params)
	marked := false
	for _, fn := range m.Functions {
		contexts := make(map[string]bool)
		for i := range params[fn] {
			contexts[ir.ParseOperand(fn.ParamList()[i]).Value] = true
		}
		marks, defs := 0, ssaDefs(fn)
		for _, block := range fn.Blocks {
			var insts []*ir.Instruction
			for _, inst := range block.Instructions {
				if inst.Op == "getelementptr" {
					base := &inst.Operands[0]
					def := defs[base.Value]
					if contexts[base.Value] || structs[inst.Type] && (def == nil || !isAllocation(def)) {
						mark := fmt.Sprintf("%%tinybpf.context.%d", marks)
						insts = append(insts, newInst(mark, fmt.Sprintf("call ptr @%s(ptr %s)", contextMark, base.Value), dbgAttachment(inst)))
						base.Value = mark
						marks++
						marked = true
					}
				}
				insts = append(insts, inst)
			}
			block.Instructions = insts
		}
	}
	if marked {
		m.AddDeclaration(contextMarkDecl)
	}
}

// contextStructs returns the types in m, such as %main.args, of the structs whose fields the verifier allows only at
// constant offsets: the bpf package's, such as bpf.SkBuff and what its Sk points to, and the program's own that
// params, the parameters that take a context, point to.
func contextStructs(m *ir.Module, params map[*ir.Function]map[int]bool) map[string]bool {
	structs := make(map[string]bool)
	for name := range bpfKernelStructs {
		structs[ir.LocalRef(bpfPackage+"."+name)] = true
	}
	for fn, contexts := range params {
		sp := subprogram(m, fn)
		if sp == nil {
			continue
		}
		types := prototype(m, sp)
		for i := range contexts {
			if i+1 < len(types) {
				if typ := pointerBase(m, m.Meta(types[i+1])); typ != nil && typ.Fields["name"] != "" {
					structs[ir.LocalRef(ir.UnescapeString(typ.Fields["name"]))] = true
				}
			}
		}
	}
	return structs
}
