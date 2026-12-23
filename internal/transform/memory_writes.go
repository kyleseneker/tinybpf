package transform

import (
	"slices"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// memoryWrites tells where the functions of a module may write memory.
type memoryWrites struct {
	funcs  map[string]*ir.Function
	layout irLayout
	reads  map[string]bool // what onlyReads found of the functions it has looked into, by name
}

// newMemoryWrites returns the memoryWrites of m.
func newMemoryWrites(m *ir.Module) *memoryWrites {
	return &memoryWrites{funcs: m.FunctionsByName(), layout: newIRLayout(m), reads: make(map[string]bool)}
}

// onlyReads reports whether the function named name only reads the memory that the pointers it is given lead to: it
// writes none, and returns no pointer.
func (w *memoryWrites) onlyReads(name string) bool {
	if isStringComparison(name) || name == memequalCallee {
		return true
	}
	if only, ok := w.reads[name]; ok {
		return only
	}
	fn := w.funcs[name]
	if fn == nil || w.layout.carriesPointer(fn.RetType) {
		return false
	}
	w.reads[name] = false // if it calls itself
	w.reads[name] = !slices.ContainsFunc(fn.Blocks, func(block *ir.BasicBlock) bool {
		panics := terminator(block).Op == "unreachable"
		return !panics && slices.ContainsFunc(block.Instructions, w.mayWrite)
	})
	return w.reads[name]
}

// between reports whether fn may write memory on a way from from, whose value to uses, to to.
func (w *memoryWrites) between(fn *ir.Function, from, to use) bool {
	written := func(block *ir.BasicBlock, end int) bool {
		insts := block.Instructions[:end]
		if block == from.block {
			insts = insts[slices.Index(insts, from.inst)+1:]
		}
		return slices.ContainsFunc(insts, w.mayWrite)
	}
	if written(to.block, slices.Index(to.block.Instructions, to.inst)) {
		return true
	}
	preds, seen := predecessors(fn), map[*ir.BasicBlock]bool{from.block: true}
	todo := []*ir.BasicBlock{to.block}
	for ; len(todo) > 0; todo = todo[1:] {
		if todo[0] == from.block {
			continue
		}
		for _, block := range preds[todo[0]] {
			if written(block, len(block.Instructions)) {
				return true
			}
			if !seen[block] {
				seen[block] = true
				todo = append(todo, block)
			}
		}
	}
	return false
}

// mayWrite reports whether inst may write memory that was there before it.
func (w *memoryWrites) mayWrite(inst *ir.Instruction) bool {
	switch inst.Op {
	case "store", "atomicrmw", "cmpxchg", "fence":
		return true
	case "call":
		return !w.onlyReads(inst.CalleeName()) && !isStringConversion(inst.CalleeName())
	}
	return false
}
