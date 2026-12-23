package transform

import (
	"fmt"
	"slices"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// predecessors returns the blocks that branch to each block of fn, each once.
func predecessors(fn *ir.Function) map[*ir.BasicBlock][]*ir.BasicBlock {
	blocks := make(map[string]*ir.BasicBlock)
	for _, block := range fn.Blocks {
		blocks[blockRef(block)] = block
	}
	preds := make(map[*ir.BasicBlock][]*ir.BasicBlock)
	for _, block := range fn.Blocks {
		if len(block.Instructions) == 0 {
			continue
		}
		for _, ref := range block.Instructions[len(block.Instructions)-1].Blocks {
			if to := blocks[ref]; !slices.Contains(preds[to], block) {
				preds[to] = append(preds[to], block)
			}
		}
	}
	return preds
}

// insertBetween inserts insts into fn on the way from the block from to the block to, which it branches to: in a new
// block, whose branch has the debug location dbg attaches.
func insertBetween(fn *ir.Function, from, to *ir.BasicBlock, insts []*ir.Instruction, dbg string) {
	branch := ir.ParseInstruction("  br label " + blockRef(to) + dbg)
	between := &ir.BasicBlock{Label: fmt.Sprintf("tinybpf.edge.%d", len(fn.Blocks)),
		Instructions: slices.Concat(insts, []*ir.Instruction{branch})}
	fn.Blocks = append(fn.Blocks, between)
	renameBlock(from.Instructions[len(from.Instructions)-1], to, between)
	for _, inst := range to.Instructions {
		if inst.Op == "phi" {
			renameBlock(inst, from, between)
		}
	}
}

// renameBlock makes inst, a branch or phi, name the block to where it names from.
func renameBlock(inst *ir.Instruction, from, to *ir.BasicBlock) {
	for i, ref := range inst.Blocks {
		if ref == blockRef(from) {
			inst.Blocks[i] = blockRef(to)
		}
	}
}

// blockRef returns the reference to block, as a branch names it, such as %entry.
func blockRef(block *ir.BasicBlock) string {
	return "%" + block.Label // which has the quotes a reference has
}
