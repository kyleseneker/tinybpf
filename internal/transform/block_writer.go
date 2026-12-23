package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// blockWriter writes a function anew, with some of its instructions replaced by others, which may be in blocks of their
// own.
type blockWriter struct {
	*placeFinder
	prefix string            // of the names it gives
	n      int               // the names given so far
	blocks []*ir.BasicBlock  // those written, the last of them unfinished
	slots  []*ir.Instruction // the allocas to add to the function
	dbg    string            // the debug location of the instruction being replaced, as dbgAttachment returns it
}

// newBlockWriter returns a blockWriter for fn, a function of p's module, whose names start with prefix.
func newBlockWriter(p *places, fn *ir.Function, prefix string) *blockWriter {
	return &blockWriter{placeFinder: p.of(fn), prefix: prefix}
}

// rewrite writes fn anew. replace writes what replaces an instruction, and reports whether it did, or else rewrite
// writes the instruction.
func (w *blockWriter) rewrite(fn *ir.Function, replace func(*ir.Instruction) bool) {
	last := make(map[string]string) // the block that ends as each block did that others now split, by reference
	var phis []*ir.Instruction
	for _, block := range fn.Blocks {
		insts := block.Instructions
		block.Instructions = make([]*ir.Instruction, 0, len(insts))
		w.blocks = append(w.blocks, block)
		for _, inst := range insts {
			if inst.Op == "phi" {
				phis = append(phis, inst)
			}
			w.dbg = dbgAttachment(inst)
			if !replace(inst) {
				w.current().Instructions = append(w.current().Instructions, inst)
			}
		}
		last[blockRef(block)] = blockRef(w.current())
	}
	for _, phi := range phis {
		for i, from := range phi.Blocks {
			phi.Blocks[i] = last[from]
		}
	}
	fn.Blocks = w.blocks
	fn.Blocks[0].Instructions = append(w.slots, fn.Blocks[0].Instructions...)
}

// current returns the block being written.
func (w *blockWriter) current() *ir.BasicBlock {
	return w.blocks[len(w.blocks)-1]
}

// start starts a new block, which ref, such as %copy.0.end, refers to.
func (w *blockWriter) start(ref string) {
	w.blocks = append(w.blocks, &ir.BasicBlock{Label: ir.LocalName(ref)})
}

// emit adds the instruction that format and args make to the block being written.
func (w *blockWriter) emit(format string, args ...any) {
	w.current().Instructions = append(w.current().Instructions,
		ir.ParseInstruction("  "+fmt.Sprintf(format, args...)+w.dbg))
}

// name returns a new name for a local value.
func (w *blockWriter) name() string {
	w.n++
	return fmt.Sprintf("%%%s.%d", w.prefix, w.n-1)
}

// load writes a load of width bytes at at, an offset from addr, and returns their value.
func (w *blockWriter) load(addr, at string, width int) string {
	from, value := w.name(), w.name()
	w.emit("%s = getelementptr i8, ptr %s, i64 %s", from, addr, at)
	w.emit("%s = load i%d, ptr %s, align %d", value, 8*width, from, width)
	return value
}

// store writes a store of value to the width bytes at at, an offset from addr.
func (w *blockWriter) store(addr, at string, width int, value string) {
	to := w.name()
	w.emit("%s = getelementptr i8, ptr %s, i64 %s", to, addr, at)
	w.emit("store i%d %s, ptr %s, align %d", 8*width, value, to, width)
}
