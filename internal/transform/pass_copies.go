package transform

import (
	"encoding/binary"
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
// hold it, or compares the addresses if it is too large for one. A copy of a constant string stores its bytes without
// loading them, as clang's does. A copy, or an llvm.memset, that takes more than maxStores stores is a loop, which llc
// makes of none.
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
	dst    string
	value  func(at string, width int) string // returns the value of the width bytes to store at at, an offset
	pieces []piece
}

// piece is what one store of a memoryOp writes: width bytes, at an offset.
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
	if w.copyString(dst, src, size) {
		return true
	}
	up, down := true, false
	if isMove {
		up, down = directions(dst, src, size)
	}
	op := w.copyOf(dst, src, size)
	switch {
	case up:
		w.move(op)
	case down:
		w.move(op.reversed())
	case len(op.pieces) <= maxScalars:
		values := make([]string, len(op.pieces))
		for i, p := range op.pieces {
			values[i] = op.value(strconv.Itoa(p.at), p.width)
		}
		for i, p := range op.pieces {
			w.store(op.dst, strconv.Itoa(p.at), p.width, values[i])
		}
	case size > maxBuffer:
		before, label := w.name(), w.name()
		w.emit("%s = icmp ule ptr %s, %s", before, dst.value, src.value)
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
		w.move(w.copyOf(through, src, size))
		w.move(w.copyOf(dst, through, size))
	}
	return true
}

// copyOf returns the copy of size bytes from src to dst.
func (w *copyWriter) copyOf(dst, src address, size int) memoryOp {
	load := func(at string, width int) string { return w.load(src.value, at, width) }
	return memoryOp{dst: dst.value, value: load, pieces: pieces(size, dst, src)}
}

// copyString writes the copy of size bytes from src to dst, and reports whether src is a constant string that at most
// maxStores stores write.
func (w *copyWriter) copyString(dst, src address, size int) bool {
	if len(src.places) != 1 || !src.places[0].fixed {
		return false
	}
	from := src.places[0]
	text, ok := constantString(w.globals[ir.RefName(from.root)])
	if !ok || from.offset < 0 || from.offset+size > len(text) {
		return false
	}
	op := memoryOp{dst: dst.value, pieces: pieces(size, dst)}
	op.value = func(at string, width int) string {
		i, _ := strconv.Atoi(at)
		var word [8]byte
		copy(word[:width], text[from.offset+i:])
		return strconv.FormatUint(binary.LittleEndian.Uint64(word[:]), 10)
	}
	if len(op.pieces) > maxStores {
		return false
	}
	w.move(op)
	return true
}

// fill writes what inst is compiled to, and reports whether it is an llvm.memset that llc cannot compile.
func (w *copyWriter) fill(inst *ir.Instruction) bool {
	if !strings.HasPrefix(inst.CalleeName(), "llvm.memset.") {
		return false
	}
	size, ok := constantSize(inst)
	fill, err := strconv.Atoi(inst.Call.Args[1].Value)
	if !ok || err != nil {
		return false
	}
	width := min(max(ir.Align(inst.Call.Args[0].Attrs), 1), 8)
	if size/width+bits.OnesCount(uint(size%width)) <= maxStores {
		return false
	}
	splat := func(_ string, width int) string {
		return strconv.FormatInt(int64(fill)*0x0101010101010101>>(64-8*width), 10)
	}
	dst := w.address(inst.Call.Args[0])
	w.move(memoryOp{dst: dst.value, value: splat, pieces: pieces(size, dst)})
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
		at, width := strconv.Itoa(op.pieces[i].at), op.pieces[i].width
		w.store(op.dst, at, width, op.value(at, width))
	}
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
	w.store(op.dst, at, run[0].width, op.value(at, run[0].width))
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
	f := placeFinder{w: w, seen: make(map[string]place)}
	f.follow(place{root: ptr.Value, fixed: true})
	for i := range f.places {
		f.places[i].fixed = f.places[i].fixed && !f.varies
	}
	return address{value: ptr.Value, align: ir.Align(ptr.Attrs), places: f.places}
}

// placeFinder finds the places that an address may lead to.
type placeFinder struct {
	w      *copyWriter
	seen   map[string]place // those followed, by root
	varies bool             // whether one was reached at two offsets, as an address that a loop steps is
	places []place
}

// follow adds the places that p, whose root may be computed from others, leads to.
func (f *placeFinder) follow(p place) {
	if before, ok := f.seen[p.root]; ok {
		f.varies = f.varies || before.offset != p.offset || before.fixed != p.fixed
		return
	}
	f.seen[p.root] = p
	switch def := f.w.definition(p.root); {
	case def != nil && def.Op == "getelementptr":
		offset, ok := f.w.layout.constantOffset(def)
		p.root, p.offset, p.fixed = def.Operands[0].Value, p.offset+offset, p.fixed && ok
		f.follow(p)
	case def != nil && (def.Op == "phi" || def.Op == "select"):
		p.passed = p.passed || def.Op == "phi"
		for _, chosen := range def.Operands {
			if chosen.Type == "ptr" { // not a select's condition
				p.root = chosen.Value
				f.follow(p)
			}
		}
	default:
		p.kind, p.align = f.w.root(p.root)
		f.places = append(f.places, p)
	}
}

// definition returns the instruction that computes v, also if v is a constant getelementptr, or nil if none does.
func (w *copyWriter) definition(v string) *ir.Instruction {
	if gep, args, ok := strings.Cut(v, "("); ok && strings.HasPrefix(gep, "getelementptr ") {
		return ir.ParseInstruction("  %constant = " + gep + strings.TrimSuffix(args, ")"))
	}
	return w.defs[v]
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
func directions(dst, src address, size int) (up, down bool) {
	up, down = true, true
	for _, to := range dst.places {
		for _, from := range src.places {
			if to.apart(from) {
				continue
			}
			ahead, ok := to.ahead(from)
			up = up && ok && (ahead <= 0 || ahead >= size)
			down = down && ok && (ahead >= 0 || -ahead >= size)
		}
	}
	return up, down
}

// apart reports whether what is at p and at q, two places, never overlaps, unless they are the same one.
func (p place) apart(q place) bool {
	switch {
	case p.kind == unknownPlace || q.kind == unknownPlace:
		return false
	case p.kind == objectPlace && q.kind == objectPlace: // of one object, or of two
		return p.fixed && q.fixed && p.offset == q.offset
	}
	return p.kind != q.kind || p.root != q.root
}

// ahead returns how many bytes p is ahead of q, and whether that is known.
func (p place) ahead(q place) (int, bool) {
	moved := (p.passed || q.passed) && p.kind != stackPlace && p.kind != variablePlace
	return p.offset - q.offset, p.root == q.root && p.fixed && q.fixed && !moved
}
