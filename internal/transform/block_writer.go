package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// blockWriter writes a function anew, with some of its instructions replaced by others, which may be in blocks of their
// own.
type blockWriter struct {
	*placeFinder
	prefix string                 // of the names it gives
	n      int                    // the names given so far
	blocks []*ir.BasicBlock       // those written, the last of them unfinished
	slots  []*ir.Instruction      // the allocas to add to the function
	exits  map[[2]string][]string // the blocks that also branch where a block of the function does, by the two's references
	dbg    string                 // the debug location of the instruction being replaced, as dbgAttachment returns it
}

// newBlockWriter returns a blockWriter for fn, a function of p's module, whose names start with prefix.
func newBlockWriter(p *places, fn *ir.Function, prefix string) *blockWriter {
	return &blockWriter{placeFinder: p.of(fn), prefix: prefix, exits: make(map[[2]string][]string)}
}

// rewrite writes fn anew. replace writes what replaces an instruction, and reports whether it did, or else rewrite
// writes the instruction.
func (w *blockWriter) rewrite(fn *ir.Function, replace func(*ir.Instruction) bool) {
	last := make(map[string]string)            // the block that ends as each block did that others now split, by reference
	phis := make(map[string][]*ir.Instruction) // by the reference of their block
	for _, block := range fn.Blocks {
		insts, ref := block.Instructions, blockRef(block)
		block.Instructions = make([]*ir.Instruction, 0, len(insts))
		w.blocks = append(w.blocks, block)
		for _, inst := range insts {
			if inst.Op == "phi" {
				phis[ref] = append(phis[ref], inst)
			}
			w.dbg = dbgAttachment(inst)
			if !replace(inst) {
				w.current().Instructions = append(w.current().Instructions, inst)
			}
		}
		last[ref] = blockRef(w.current())
	}
	for ref, of := range phis {
		for _, phi := range of {
			for i, from := range phi.Blocks {
				phi.Blocks[i] = last[from]
				for _, exit := range w.exits[[2]string{from, ref}] {
					phi.Operands, phi.Blocks = append(phi.Operands, phi.Operands[i]), append(phi.Blocks, exit)
				}
			}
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
	w.write(ir.ParseInstruction("  " + fmt.Sprintf(format, args...) + w.dbg))
}

// write adds insts to the block being written.
func (w *blockWriter) write(insts ...*ir.Instruction) {
	for _, inst := range insts {
		if inst.SSAName != "" {
			w.defs[inst.SSAName] = inst
		}
	}
	w.current().Instructions = append(w.current().Instructions, insts...)
}

// name returns a new name for a local value.
func (w *blockWriter) name() string {
	w.n++
	return fmt.Sprintf("%%%s.%d", w.prefix, w.n-1)
}

// offset is how far something is from an address: by, a value unless it is "", and bytes more.
type offset struct {
	by    string
	bytes int
}

// load writes a load of the width bytes that are at from addr, which are aligned to align, and returns their value.
func (w *blockWriter) load(addr string, at offset, width, align int) string {
	from, value := w.add(addr, at), w.name()
	w.emit("%s = load i%d, ptr %s, align %d", value, 8*width, from, align)
	return value
}

// store writes a store of value to the width bytes that are at from addr.
func (w *blockWriter) store(addr string, at offset, width int, value string) {
	w.emit("store i%d %s, ptr %s, align %d", 8*width, value, w.add(addr, at), width)
}

// add writes the address that is at from addr, and returns it. It adds the bytes last, for llc to have the load or store
// that takes the address add them.
func (w *blockWriter) add(addr string, at offset) string {
	if at.by != "" {
		to := w.name()
		w.emit("%s = getelementptr i8, ptr %s, i64 %s", to, addr, at.by)
		addr = to
	}
	if at.by == "" || at.bytes != 0 {
		to := w.name()
		w.emit("%s = getelementptr i8, ptr %s, i64 %d", to, addr, at.bytes)
		addr = to
	}
	return addr
}

// sum writes name, the sum of v, a value of type typ, and by, an i64, as an instruction that llc makes no other of.
func (w *blockWriter) sum(name, typ, v, by string) {
	w.emit(`%s = call %s asm "$0 += $2", "=r,0,r"(%s %s, i64 %s)`, name, typ, typ, v, by)
}

// total writes at, whose by is a value, as one value, and returns it.
func (w *blockWriter) total(at offset) string {
	if at.bytes == 0 {
		return at.by
	}
	total := w.name()
	w.emit("%s = add i64 %s, %d", total, at.by, at.bytes)
	return total
}

// offsetOf returns the offset of e's element from its array, a value that it writes if there is none yet.
func (w *blockWriter) offsetOf(e element) string {
	if e.size == 1 {
		return e.index
	}
	by := w.name()
	w.emit("%s = mul i64 %s, %d", by, e.index, e.size)
	return by
}
