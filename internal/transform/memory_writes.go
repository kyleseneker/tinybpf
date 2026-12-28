package transform

import (
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// memoryWrites tells where the functions of a module may write memory.
type memoryWrites struct {
	funcs  map[string]*ir.Function
	layout irLayout
	reads  map[string]bool // what onlyReads found of the functions it has looked into, by name
	pure   map[string]bool // pureIntrinsics'
}

// newMemoryWrites returns the memoryWrites of m.
func newMemoryWrites(m *ir.Module) *memoryWrites {
	return &memoryWrites{funcs: m.FunctionsByName(), layout: newIRLayout(m), reads: make(map[string]bool),
		pure: pureIntrinsics(m)}
}

// pureIntrinsics returns the names of the LLVM intrinsics m declares that write no memory a program can read, such as
// llvm.bswap.i32, by the memory attribute LLVM gives their declarations.
func pureIntrinsics(m *ir.Module) map[string]bool {
	groups := make(map[string]string)
	for _, ag := range m.AttrGroups {
		groups["#"+ag.ID] = ag.Body
	}
	pure := make(map[string]bool)
	for _, e := range m.Entries {
		if e.Kind != ir.TopDeclare || e.Declare == nil || !isLLVMName(e.Declare.Name) {
			continue
		}
		for _, word := range ir.Words(e.Declare.Attrs) {
			if writesNoMemory(word) || writesNoMemory(groups[word]) {
				pure[e.Declare.Name] = true
			}
		}
	}
	return pure
}

// writesNoMemory reports whether attrs, an attribute list, has a memory attribute by which a function writes none that a
// program can read, such as memory(none), or memory(inaccessiblemem: write), as llvm.assume has.
func writesNoMemory(attrs string) bool {
	for _, word := range ir.Words(attrs) {
		effects, ok := strings.CutPrefix(word, "memory(")
		if !ok {
			continue
		}
		return !slices.ContainsFunc(strings.Split(strings.TrimSuffix(effects, ")"), ","), func(effect string) bool {
			return strings.HasSuffix(effect, "write") && !strings.HasPrefix(strings.TrimSpace(effect), "inaccessiblemem:")
		})
	}
	return false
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

// mayWriteThrough reports whether memory may be written through an address that inst, an instruction of fn, uses: whether
// it does more than load from it, compare it, compute an address within it that is used for no more, or give it to a
// function that only reads. A call that makes a number of it, which it may return, may lead to a write.
func (w *memoryWrites) mayWriteThrough(fn *ir.Function, inst *ir.Instruction) bool {
	switch inst.Op {
	case "load", "icmp":
		return false
	case "call":
		return !w.onlyReads(inst.CalleeName()) || inst.Call.RetType != "void" &&
			(w.convertsPointer(inst.CalleeName(), make(map[string]bool)) ||
				slices.ContainsFunc(inst.Call.Args, func(arg ir.Operand) bool { return strings.Contains(arg.Value, "ptrtoint (") }))
	case "getelementptr":
		return slices.ContainsFunc(usesOf(fn, inst.SSAName), func(u use) bool { return w.mayWriteThrough(fn, u.inst) })
	}
	return true
}

// convertsPointer reports whether the function named name, or one that it calls, converts a pointer to a number. It has
// looked into the functions of seen.
func (w *memoryWrites) convertsPointer(name string, seen map[string]bool) bool {
	fn := w.funcs[name]
	if fn == nil || seen[name] {
		return false
	}
	seen[name] = true
	return slices.ContainsFunc(fn.Blocks, func(block *ir.BasicBlock) bool {
		return slices.ContainsFunc(block.Instructions, func(inst *ir.Instruction) bool {
			return inst.Op == "ptrtoint" || w.convertsPointer(inst.CalleeName(), seen)
		})
	})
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
		name := inst.CalleeName()
		return !w.pure[name] && !isStringConversion(name) && !w.onlyReads(name)
	}
	return false
}
