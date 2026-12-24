package transform

import (
	"encoding/binary"
	"fmt"
	"math"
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

// copiesModule compiles each copy, an llvm.memcpy or llvm.memmove, to loads that are each stored before the next. llc
// loads all that a memmove copies before it stores any, and much of what a memcpy does, so it needs up to eight times
// the bytes on the stack. A copy between memory that may overlap goes the way that reads each byte before it writes
// there. If that depends on the addresses, it goes through registers, or a variable if they don't hold it, or compares
// the addresses if it is too large for one. A copy of a constant string stores its bytes without loading them, as
// clang's does. A copy or an llvm.memset that takes more than maxStores stores, or whose length is a variable, is a
// loop, as llc compiles neither.
func copiesModule(m *ir.Module) {
	p := newPlaces(m)
	for _, fn := range m.Functions {
		w := &copyWriter{newBlockWriter(p, fn, "copy")}
		w.rewrite(fn, w.compile)
	}
}

// copyWriter writes a function anew with its copies compiled.
type copyWriter struct {
	*blockWriter
}

// memoryOp is a copy or fill of a constant number of bytes.
type memoryOp struct {
	dst    string
	value  func(at offset, width int) string // returns the value of the width bytes to store there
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

// compile writes what inst is compiled to, and reports whether it is a copy, or a fill that llc cannot compile. One of
// either no bytes or a constant number, as copy(buf[n:], "/") is, is a branch to one of that number.
func (w *copyWriter) compile(inst *ir.Instruction) bool {
	if !strings.HasPrefix(inst.CalleeName(), "llvm.mem") || inst.Call.Arg(3).Value != "false" {
		return false
	}
	cond, size := w.sizeIf(inst.Call.Args[2].Value)
	if size == 0 {
		return w.copy(inst) || w.fill(inst)
	}
	call := *inst.Call
	call.Args = slices.Clone(call.Args)
	call.Args[2].Value = strconv.Itoa(size)
	w.when(cond, func() {
		for i := range call.Args[:2] {
			if call.Args[i].Type == "ptr" { // not the byte that an llvm.memset stores
				call.Args[i].Value = w.inVariable(call.Args[i].Value, size)
			}
		}
		if known := (&ir.Instruction{Op: inst.Op, Call: &call, Metadata: inst.Metadata}); !w.copy(known) && !w.fill(known) {
			w.write(known)
		}
	})
	return true
}

// sizeIf returns the condition and the constant that size, a value, is if the condition holds, and 0 otherwise, or a
// constant of 0 if size isn't such a value.
func (w *copyWriter) sizeIf(size string) (cond string, constant int) {
	def := w.defs[size]
	switch {
	case def == nil:
	case def.Op == "zext" && def.Operands[0].Type == "i1":
		return def.Operands[0].Value, 1
	case def.Op == "select" && def.Operands[2].Value == "0":
		constant, _ = strconv.Atoi(def.Operands[1].Value)
		return def.Operands[0].Value, constant
	}
	return "", 0
}

// when writes a branch to what then writes, if cond holds. The verifier of Linux 6.6 and older doesn't learn from n != 8,
// which opt makes of n < 8 if n is at most 8, so this branches on n < 8 and on n > 8 instead.
func (w *copyWriter) when(cond string, then func()) {
	label := w.name()
	if def := w.defs[cond]; def != nil && def.Op == "icmp" && def.Pred == "ne" && def.Operands[0].Type != "ptr" {
		less, typ, x, y := w.name(), def.Operands[0].Type, def.Operands[0].Value, def.Operands[1].Value
		w.emit("%s = icmp ult %s %s, %s", less, typ, x, y)
		w.emit("br i1 %s, label %s.then, label %s.not", less, label, label)
		w.start(label + ".not")
		cond = w.name()
		w.emit("%s = icmp ugt %s %s, %s", cond, typ, x, y)
	}
	w.emit("br i1 %s, label %s.then, label %s.end", cond, label, label)
	w.start(label + ".then")
	then()
	w.emit("br label %s.end", label)
	w.start(label + ".end")
}

// copy writes what inst is compiled to, and reports whether it is a copy.
func (w *copyWriter) copy(inst *ir.Instruction) bool {
	isMove := strings.HasPrefix(inst.CalleeName(), "llvm.memmove.")
	if !isMove && !strings.HasPrefix(inst.CalleeName(), "llvm.memcpy.") {
		return false
	}
	dst, src := w.address(inst.Call.Args[0]), w.address(inst.Call.Args[1])
	size, err := strconv.Atoi(inst.Call.Args[2].Value)
	if err != nil {
		size = math.MaxInt
	}
	up, down := true, false
	if isMove {
		up, down = directions(dst, src, size)
	}
	if err != nil {
		w.copyVariable(dst, src, inst.Call.Args[2].Value, up, down)
		return true
	}
	op := w.copyOf(dst, src, size)
	switch {
	case w.copyString(dst, src, size):
	case up:
		w.move(op)
	case down:
		w.move(op.reversed())
	case len(op.pieces) <= maxScalars:
		values := make([]string, len(op.pieces))
		for i, p := range op.pieces {
			values[i] = op.value(offset{bytes: p.at}, p.width)
		}
		for i, p := range op.pieces {
			w.store(op.dst, offset{bytes: p.at}, p.width, values[i])
		}
	case size > maxBuffer:
		w.branch(dst, src, func() { w.move(op) }, func() { w.move(op.reversed()) })
	default:
		slot := ir.ParseInstruction(fmt.Sprintf("  %s = alloca [%d x i8], align 8", w.name(), size))
		w.slots, w.defs[slot.SSAName] = append(w.slots, slot), slot
		through := w.address(ir.Operand{Type: "ptr", Value: slot.SSAName})
		w.move(w.copyOf(through, src, size))
		w.move(w.copyOf(dst, through, size))
	}
	return true
}

// branch writes a branch to what up writes, if dst is not after src, or else to what down writes.
func (w *copyWriter) branch(dst, src address, up, down func()) {
	before, label := w.name(), w.name()
	w.emit("%s = icmp ule ptr %s, %s", before, dst.value, src.value)
	w.emit("br i1 %s, label %s.up, label %s.down", before, label, label)
	w.start(label + ".up")
	up()
	w.emit("br label %s.end", label)
	w.start(label + ".down")
	down()
	w.emit("br label %s.end", label)
	w.start(label + ".end")
}

// copyOf returns the copy of size bytes from src to dst.
func (w *copyWriter) copyOf(dst, src address, size int) memoryOp {
	value := func(at offset, width int) string { return w.load(src.value, at, width, width) }
	return memoryOp{dst: dst.value, value: value, pieces: pieces(size, dst, src)}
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
	op.value = func(at offset, width int) string {
		var word [8]byte
		copy(word[:width], text[from.offset+at.bytes:])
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
	fill, ok := filledByte(inst)
	if !ok {
		return false
	}
	value := func(_ offset, width int) string { return splat(fill, width) }
	size, err := strconv.Atoi(inst.Call.Args[2].Value)
	if err != nil {
		w.fillVariable(w.address(inst.Call.Args[0]), inst.Call.Args[2].Value, value)
		return true
	}
	width := min(max(ir.Align(inst.Call.Args[0].Attrs), 1), 8)
	if size/width+bits.OnesCount(uint(size%width)) <= maxStores {
		return false
	}
	dst := w.address(inst.Call.Args[0])
	w.move(memoryOp{dst: dst.value, value: value, pieces: pieces(size, dst)})
	return true
}

// filledByte returns the byte that memset, an llvm.memset, stores, and whether it is a constant. LLVM writes one above 127
// as a negative number.
func filledByte(memset *ir.Instruction) (byte, bool) {
	fill, err := strconv.Atoi(memset.Call.Arg(1).Value)
	return byte(fill), err == nil //nolint:gosec // the same bits
}

// splat returns the integer of width bytes that are each fill.
func splat(fill byte, width int) string {
	return strconv.FormatUint(uint64(fill)*0x0101010101010101>>(64-8*width), 10)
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
		at, width := offset{bytes: op.pieces[i].at}, op.pieces[i].width
		w.store(op.dst, at, width, op.value(at, width))
	}
}

// loop writes a loop over run, pieces of op that have one width. It hides the offset it steps from llc, as C's barrier_var
// does, which would count from 0 down to a negative one, and Linux 7.1 rejects an address before a map's value.
func (w *copyWriter) loop(op memoryOp, run []piece) {
	before, label := blockRef(w.current()), w.name()
	at, sum, next, done := w.name(), w.name(), w.name(), w.name()
	w.emit("br label %s.loop", label)
	w.start(label + ".loop")
	w.emit("%s = phi i64 [ %d, %s ], [ %s, %s.loop ]", at, run[0].at, before, next, label)
	w.store(op.dst, offset{by: at}, run[0].width, op.value(offset{by: at}, run[0].width))
	w.emit("%s = add i64 %s, %d", sum, at, run[1].at-run[0].at)
	w.hide(next, sum)
	w.emit("%s = icmp eq i64 %s, %d", done, at, run[len(run)-1].at)
	w.emit("br i1 %s, label %s.end, label %s.loop", done, label, label)
	w.start(label + ".end")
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
	case p.kind == unknownPlace || q.kind == unknownPlace || p.kind == packetPlace && q.kind == packetPlace:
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
