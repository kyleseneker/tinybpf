package transform

import (
	"fmt"
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// maxStores is how many stores llc compiles an llvm.memset to, and copies a copy to: one that takes more is a loop.
const maxStores = 128

// maxBuffer is the size in bytes of the largest variable that a copy between memory that may overlap goes through. A
// larger one compares the addresses, which the verifier allows only a program loaded with CAP_PERFMON.
const maxBuffer = 128

// copiesModule compiles each copy of a constant number of bytes, an llvm.memcpy or llvm.memmove, to loads that are each
// stored before the next. llc loads all that a memmove copies before it stores any, and much of what a memcpy does, so
// it needs up to eight times the bytes on the stack. A copy between memory that may overlap goes the way that reads each
// byte before it writes there. If that depends on the addresses, it goes through registers, or a variable if they don't
// hold it, or compares the addresses if it is too large for one. A copy, or an llvm.memset, that takes more than
// maxStores stores is a loop, which llc makes of none.
func copiesModule(m *ir.Module) {
	layout, globals := newIRLayout(m), m.GlobalsByName()
	for _, fn := range m.Functions {
		w := &copyWriter{layout: layout, globals: globals, defs: ssaDefs(fn)}
		w.write(fn)
	}
}

// copyWriter writes a function anew with its copies compiled.
type copyWriter struct {
	layout  irLayout
	globals map[string]*ir.Global
	defs    map[string]*ir.Instruction

	blocks []*ir.BasicBlock  // those written, the last of them unfinished
	slots  []*ir.Instruction // the allocas to add to the function
	n      int               // the names given so far
	dbg    string            // the debug location of the copy being written, as dbgAttachment returns it
}

// memoryOp is a copy or fill of a constant number of bytes.
type memoryOp struct {
	dst, src string // src is "" for a fill
	fill     int    // the byte that a fill stores
	pieces   []piece
}

// piece is what one load or store of a memoryOp moves: width bytes, at an offset.
type piece struct {
	at, width int
}

// reversed returns op with its pieces in the reverse order.
func (op memoryOp) reversed() memoryOp {
	op.pieces = slices.Clone(op.pieces)
	slices.Reverse(op.pieces)
	return op
}

// write compiles the copies of fn.
func (w *copyWriter) write(fn *ir.Function) {
	last := make(map[string]string) // the block that ends as each block did that a loop now splits, by reference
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
			if !w.copy(inst) && !w.fill(inst) {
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
func (w *copyWriter) current() *ir.BasicBlock {
	return w.blocks[len(w.blocks)-1]
}

// start starts a new block, which ref, such as %copy.0.end, refers to.
func (w *copyWriter) start(ref string) {
	w.blocks = append(w.blocks, &ir.BasicBlock{Label: ir.LocalName(ref)})
}

// emit adds the instruction that format and args make to the block being written.
func (w *copyWriter) emit(format string, args ...any) {
	w.current().Instructions = append(w.current().Instructions,
		ir.ParseInstruction("  "+fmt.Sprintf(format, args...)+w.dbg))
}

// name returns a new name for a local value.
func (w *copyWriter) name() string {
	w.n++
	return fmt.Sprintf("%%copy.%d", w.n-1)
}

// constantSize returns the size of inst, a call of an LLVM intrinsic that sets or copies memory, unless it is known
// only at run time or the call is volatile.
func constantSize(inst *ir.Instruction) (int, bool) {
	size, err := strconv.Atoi(inst.Call.Arg(2).Value)
	return size, err == nil && inst.Call.Arg(3).Value == "false"
}

// copy writes what inst is compiled to, and reports whether it is a copy of a constant size.
func (w *copyWriter) copy(inst *ir.Instruction) bool {
	isMove := strings.HasPrefix(inst.CalleeName(), "llvm.memmove.")
	if !isMove && !strings.HasPrefix(inst.CalleeName(), "llvm.memcpy.") {
		return false
	}
	size, ok := constantSize(inst)
	if !ok {
		return false
	}
	dst, src := w.address(inst.Call.Args[0]), w.address(inst.Call.Args[1])
	op := memoryOp{dst: dst.value, src: src.value, pieces: pieces(size, dst, src)}
	up, down := true, false
	if isMove {
		up, down = w.directions(dst, src, size)
	}
	switch {
	case up:
		w.move(op)
	case down:
		w.move(op.reversed())
	case len(op.pieces) <= maxScalars:
		values := make([]string, len(op.pieces))
		for i, p := range op.pieces {
			values[i] = w.load(op.src, strconv.Itoa(p.at), p.width)
		}
		for i, p := range op.pieces {
			w.store(op.dst, strconv.Itoa(p.at), p.width, values[i])
		}
	case size > maxBuffer:
		before, label := w.name(), w.name()
		w.emit("%s = icmp ule ptr %s, %s", before, op.dst, op.src)
		w.emit("br i1 %s, label %s.up, label %s.down", before, label, label)
		w.start(label + ".up")
		w.move(op)
		w.emit("br label %s.end", label)
		w.start(label + ".down")
		w.move(op.reversed())
		w.emit("br label %s.end", label)
		w.start(label + ".end")
	default:
		slot := ir.ParseInstruction(fmt.Sprintf("  %s = alloca [%d x i8], align 8", w.name(), size))
		w.slots, w.defs[slot.SSAName] = append(w.slots, slot), slot
		through := w.address(ir.Operand{Type: "ptr", Value: slot.SSAName})
		w.move(memoryOp{dst: through.value, src: op.src, pieces: pieces(size, through, src)})
		w.move(memoryOp{dst: op.dst, src: through.value, pieces: pieces(size, dst, through)})
	}
	return true
}

// fill writes what inst is compiled to, and reports whether it is an llvm.memset that llc cannot compile.
func (w *copyWriter) fill(inst *ir.Instruction) bool {
	if !strings.HasPrefix(inst.CalleeName(), "llvm.memset.") {
		return false
	}
	size, ok := constantSize(inst)
	value, err := strconv.Atoi(inst.Call.Args[1].Value)
	if !ok || err != nil {
		return false
	}
	width := min(max(ir.Align(inst.Call.Args[0].Attrs), 1), 8)
	if size/width+bits.OnesCount(uint(size%width)) <= maxStores { //nolint:gosec // neither is negative
		return false
	}
	dst := w.address(inst.Call.Args[0])
	w.move(memoryOp{dst: dst.value, fill: value, pieces: pieces(size, dst)})
	return true
}

// pieces returns the pieces that size bytes at addrs take, each as wide as its alignment at all of them allows.
func pieces(size int, addrs ...address) []piece {
	var pieces []piece
	for at := 0; at < size; {
		width := 8
		for _, a := range addrs {
			width = min(width, a.alignAt(at))
		}
		for width > size-at {
			width /= 2
		}
		pieces = append(pieces, piece{at, width})
		at += width
	}
	return pieces
}

// move writes op piece by piece, in order.
func (w *copyWriter) move(op memoryOp) {
	for i := 0; i < len(op.pieces); i++ {
		alike := slices.IndexFunc(op.pieces[i:], func(p piece) bool { return p.width != op.pieces[i].width })
		if alike < 0 {
			alike = len(op.pieces) - i
		}
		if len(op.pieces) > maxStores && alike > maxScalars {
			w.loop(op, op.pieces[i:i+alike])
			i += alike - 1
			continue
		}
		w.step(op, strconv.Itoa(op.pieces[i].at), op.pieces[i].width)
	}
}

// step writes the load and store of width bytes at at, an offset, for op.
func (w *copyWriter) step(op memoryOp, at string, width int) {
	if op.src == "" {
		splat := int64(op.fill) * 0x0101010101010101 >> (64 - 8*width)
		w.store(op.dst, at, width, strconv.FormatInt(splat, 10))
		return
	}
	w.store(op.dst, at, width, w.load(op.src, at, width))
}

// load writes a load of width bytes at at, an offset from addr, and returns their value.
func (w *copyWriter) load(addr, at string, width int) string {
	from, value := w.name(), w.name()
	w.emit("%s = getelementptr i8, ptr %s, i64 %s", from, addr, at)
	w.emit("%s = load i%d, ptr %s, align %d", value, 8*width, from, width)
	return value
}

// store writes a store of value to the width bytes at at, an offset from addr.
func (w *copyWriter) store(addr, at string, width int, value string) {
	to := w.name()
	w.emit("%s = getelementptr i8, ptr %s, i64 %s", to, addr, at)
	w.emit("store i%d %s, ptr %s, align %d", 8*width, value, to, width)
}

// loop writes a loop over run, pieces of op that have one width. It hides the offset it steps from llc, as C's barrier_var
// does, which would count from 0 down to a negative one, and Linux 7.1 rejects an address before a map's value.
func (w *copyWriter) loop(op memoryOp, run []piece) {
	before, label := blockRef(w.current()), w.name()
	at, sum, next, done := w.name(), w.name(), w.name(), w.name()
	w.emit("br label %s.loop", label)
	w.start(label + ".loop")
	w.emit("%s = phi i64 [ %d, %s ], [ %s, %s.loop ]", at, run[0].at, before, next, label)
	w.step(op, at, run[0].width)
	w.emit("%s = add i64 %s, %d", sum, at, run[1].at-run[0].at)
	w.emit(`%s = call i64 asm sideeffect "", "=r,0"(i64 %s) nounwind`, next, sum)
	w.emit("%s = icmp eq i64 %s, %d", done, at, run[len(run)-1].at)
	w.emit("br i1 %s, label %s.end, label %s.loop", done, label, label)
	w.start(label + ".end")
}

// address is an address that a copy or fill is given.
type address struct {
	value  string
	align  int     // as the call says
	places []place // where it may lead to
}

// place is memory: what root, a value, points to, or, if fixed, what is offset bytes on.
type place struct {
	root   string
	kind   placeKind
	align  int // that of what root points to
	offset int
	fixed  bool
	passed bool // through a phi, so that root may have another value now, as in the next pass of a loop
}

// placeKind is what a place's root points to the start of.
type placeKind int

// The kinds of places.
const (
	unknownPlace  placeKind = iota
	stackPlace              // a local variable
	variablePlace           // a global variable
	objectPlace             // the result of one of objectHelpers
)

// objectHelpers are the helpers that return the start of an object, such as a map's value, which the kernel aligns to 8
// bytes, or nil.
var objectHelpers = map[string]bool{
	"map_lookup_elem": true, "map_lookup_percpu_elem": true, "ringbuf_reserve": true, "sk_storage_get": true,
	"inode_storage_get": true, "task_storage_get": true, "cgrp_storage_get": true,
}

// alignAt returns the alignment, of up to 8, that a is known to have at bytes on.
func (a address) alignAt(at int) int {
	align := 8
	for _, p := range a.places {
		if !p.fixed {
			align = 1
		}
		align = min(align, alignOf(p.align, p.offset+at))
	}
	return max(align, alignOf(a.align, at))
}

// alignOf returns the alignment, of up to 8, of what is offset bytes on from what is aligned to align.
func alignOf(align, offset int) int {
	align = min(max(align, 1), 8)
	for offset%align != 0 {
		align /= 2
	}
	return align
}

// address returns the address that ptr, an argument of a copy or fill, is.
func (w *copyWriter) address(ptr ir.Operand) address {
	a := address{value: ptr.Value, align: ir.Align(ptr.Attrs)}
	seen, varies := make(map[string]place), false
	var follow func(p place)
	follow = func(p place) {
		if before, ok := seen[p.root]; ok {
			varies = varies || before.offset != p.offset || before.fixed != p.fixed // as an address that a loop steps
			return
		}
		seen[p.root] = p
		def := w.defs[p.root]
		if gep, args, ok := strings.Cut(p.root, "("); ok && strings.HasPrefix(gep, "getelementptr ") {
			def = ir.ParseInstruction("  %constant = " + gep + strings.TrimSuffix(args, ")"))
		}
		switch {
		case def != nil && def.Op == "getelementptr":
			offset, ok := w.layout.constantOffset(def)
			p.root, p.offset, p.fixed = def.Operands[0].Value, p.offset+offset, p.fixed && ok
			follow(p)
		case def != nil && (def.Op == "phi" || def.Op == "select"):
			p.passed = p.passed || def.Op == "phi"
			for _, chosen := range def.Operands {
				if chosen.Type == "ptr" { // not a select's condition
					p.root = chosen.Value
					follow(p)
				}
			}
		default:
			p.kind, p.align = w.root(p.root)
			a.places = append(a.places, p)
		}
	}
	follow(place{root: ptr.Value, fixed: true})
	for i := range a.places {
		a.places[i].fixed = a.places[i].fixed && !varies
	}
	return a
}

// root returns what v, the root of a place, points to the start of, and its alignment. It aligns a local variable to 8
// bytes, for the widest loads and stores.
func (w *copyWriter) root(v string) (placeKind, int) {
	if g := w.globals[ir.RefName(v)]; g != nil {
		return variablePlace, g.Align
	}
	switch def := w.defs[v]; {
	case def != nil && def.Op == "alloca":
		def.Align = max(def.Align, 8)
		return stackPlace, def.Align
	case def != nil && def.Call != nil && def.Call.Indirect:
		if id, ok := calleeHelperID(def.Call.Callee); ok && objectHelpers[bpfHelperNames[id]] {
			return objectPlace, 8
		}
	}
	return unknownPlace, 1
}

// directions reports whether size bytes that may overlap can be copied from src to dst from the lowest up, and from the
// highest down.
func (w *copyWriter) directions(dst, src address, size int) (up, down bool) {
	up, down = true, true
	for _, to := range dst.places {
		for _, from := range src.places {
			ahead, fixed := to.offset-from.offset, to.fixed && from.fixed
			switch {
			case to.kind != from.kind && to.kind != unknownPlace && from.kind != unknownPlace:
			case to.kind == from.kind && (to.kind == stackPlace || to.kind == variablePlace) && to.root != from.root:
			case to.kind == objectPlace && from.kind == objectPlace && fixed && ahead == 0: // of one object, or of two
			case to.root == from.root && fixed && (!to.passed && !from.passed || to.kind == stackPlace ||
				to.kind == variablePlace):
				up = up && (ahead <= 0 || ahead >= size)
				down = down && (ahead >= 0 || -ahead >= size)
			default:
				return false, false
			}
		}
	}
	return up, down
}
