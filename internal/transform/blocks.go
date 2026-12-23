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
		for _, ref := range terminator(block).Blocks {
			if to := blocks[ref]; !slices.Contains(preds[to], block) {
				preds[to] = append(preds[to], block)
			}
		}
	}
	return preds
}

// loop is a loop of a function: a cycle of its blocks, which the others enter at its header.
type loop struct {
	header  *ir.BasicBlock
	latches []*ir.BasicBlock // the blocks of the cycle that branch back to header
}

// loopsAround returns the loops of fn that block is in, the innermost first.
func loopsAround(fn *ir.Function, block *ir.BasicBlock) []loop {
	preds, succs := predecessors(fn), make(map[*ir.BasicBlock][]*ir.BasicBlock)
	for to, froms := range preds {
		for _, from := range froms {
			succs[from] = append(succs[from], to)
		}
	}
	var loops []loop
	headers := make(map[*ir.BasicBlock]bool) // of the loops found, which those in them don't pass
	for {
		before, after := reachable(block, preds, headers), reachable(block, succs, headers)
		outside := func(b *ir.BasicBlock) bool { return !before[b] || !after[b] }
		i := slices.IndexFunc(fn.Blocks, func(b *ir.BasicBlock) bool {
			return !outside(b) && slices.ContainsFunc(preds[b], outside)
		})
		if i < 0 {
			return loops
		}
		header := fn.Blocks[i]
		latches := slices.DeleteFunc(slices.Clone(preds[header]), outside)
		loops = slices.Insert(loops, 0, loop{header, latches})
		headers[header] = true
	}
}

// reachable returns the blocks that next leads to from block, in one step or more, but not through those of without.
func reachable(block *ir.BasicBlock, next map[*ir.BasicBlock][]*ir.BasicBlock, without map[*ir.BasicBlock]bool) map[*ir.BasicBlock]bool {
	reached := make(map[*ir.BasicBlock]bool)
	if without[block] {
		return reached
	}
	for todo := slices.Clone(next[block]); len(todo) > 0; todo = todo[1:] {
		if b := todo[0]; !reached[b] && !without[b] {
			reached[b] = true
			todo = append(todo, next[b]...)
		}
	}
	return reached
}

// terminator returns the last instruction of block, which branches to others or returns.
func terminator(block *ir.BasicBlock) *ir.Instruction {
	return block.Instructions[len(block.Instructions)-1]
}

// insertBetween inserts insts into fn on the way from the block from to the block to, which it branches to: in a new
// block, whose branch has the debug location dbg attaches.
func insertBetween(fn *ir.Function, from, to *ir.BasicBlock, insts []*ir.Instruction, dbg string) {
	branch := ir.ParseInstruction("  br label " + blockRef(to) + dbg)
	between := &ir.BasicBlock{Label: fmt.Sprintf("tinybpf.edge.%d", len(fn.Blocks)),
		Instructions: slices.Concat(insts, []*ir.Instruction{branch})}
	fn.Blocks = append(fn.Blocks, between)
	renameBlock(terminator(from), to, between)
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
