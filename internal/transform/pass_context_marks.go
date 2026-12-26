package transform

import (
	"slices"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// contextMarksModule removes the marks of context-fields that opt left, which llc cannot compile. Not every pass
// pipeline includes LLVM's pass that removes those of accesses at variable offsets.
func contextMarksModule(m *ir.Module) {
	for _, fn := range m.Functions {
		for _, mark := range ssaDefs(fn) {
			if mark.CalleeName() != contextMark {
				continue
			}
			for _, block := range fn.Blocks {
				for _, inst := range block.Instructions {
					inst.ReplaceValue(mark.SSAName, mark.Call.Args[0].Value)
				}
				block.Instructions = slices.DeleteFunc(block.Instructions, func(inst *ir.Instruction) bool { return inst == mark })
			}
		}
	}
}
