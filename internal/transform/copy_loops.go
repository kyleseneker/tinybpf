package transform

// variableOp is a copy or fill of size bytes, a value.
type variableOp struct {
	size  string
	width int                        // of the widest words it can move
	move  func(at offset, width int) // copies or fills the word there
}

// copyVariable writes the copy from src to dst of size bytes, a value, in one of the directions that are possible.
func (w *copyWriter) copyVariable(dst, src address, size string, up, down bool) {
	to, from := w.reach(dst, size), w.reach(src, size)
	op := variableOp{size: size, width: min(dst.alignAt(0), src.alignAt(0)), move: func(at offset, width int) {
		value := w.load(from.addr, w.within(from, at, width), width, width)
		w.store(to.addr, w.within(to, at, width), width, value)
	}}
	switch {
	case up:
		w.ascend(op)
	case down:
		w.descend(op)
	default:
		w.branch(dst, src, func() { w.ascend(op) }, func() { w.descend(op) })
	}
}

// fillVariable writes the fill of size bytes, a value, at dst with what value returns.
func (w *copyWriter) fillVariable(dst address, size string, value func(at offset, width int) string) {
	to := w.reach(dst, size)
	w.ascend(variableOp{size: size, width: dst.alignAt(0), move: func(at offset, width int) {
		w.store(to.addr, w.within(to, at, width), width, value(at, width))
	}})
}

// ascend writes op from the lowest byte up: in words of its width, and then in what its size is a multiple of.
func (w *copyWriter) ascend(op variableOp) {
	at, size := "0", w.unlinked(op.size)
	for width, rest := op.width, min(op.width, w.multipleOf(op.size)); ; width = rest {
		at = w.words(at, size, width, func(end string) { op.move(offset{end, -width}, width) })
		if width == rest {
			return
		}
	}
}

// descend writes op from the highest byte down, in what its size is a multiple of, of up to its width.
func (w *copyWriter) descend(op variableOp) {
	size, width := w.unlinked(op.size), min(op.width, w.multipleOf(op.size))
	w.words("0", size, width, func(end string) {
		first := w.name()
		w.emit("%s = sub nuw nsw i64 %s, %s", first, size, end)
		op.move(offset{by: first}, width)
	})
}

// unlinked returns size, an i64, as a value that the verifier knows as much of, but not that it is size. Or else it would
// verify what follows a loop again for each number of words that size may have, as the loop's last comparison tells it.
func (w *copyWriter) unlinked(size string) string {
	value := w.name()
	w.emit(`%s = call i64 asm sideeffect "$0 *= 1", "=r,0"(i64 %s) nounwind`, value, size)
	return value
}

// words writes a loop over the words of width bytes that size bytes, a value, have from offset at up, and returns the
// offset after them. word writes what the loop does with the word that ends at end, an offset. The verifier of every
// kernel learns that size is at least end, as each word follows a comparison of the two in that order, and end is a number
// it knows, but not a constant to llc, which would compare size with 0 otherwise.
func (w *copyWriter) words(at, size string, width int, word func(end string)) string {
	start, first, more, label := w.name(), w.name(), w.name(), w.name()
	end, sum, next, again, over, after := w.name(), w.name(), w.name(), w.name(), w.name(), w.name()
	before := blockRef(w.current())
	w.emit("%s = add nuw nsw i64 %s, %d", start, at, width)
	w.hide(first, start)
	w.emit("%s = icmp uge i64 %s, %s", more, size, first)
	w.emit("br i1 %s, label %s.loop, label %s.end", more, label, label)
	w.start(label + ".loop")
	w.emit("%s = phi i64 [ %s, %s ], [ %s, %s.loop ]", end, first, before, next, label)
	word(end)
	w.emit("%s = add nuw nsw i64 %s, %d", sum, end, width)
	w.hide(next, sum)
	w.emit("%s = icmp uge i64 %s, %s", again, size, next)
	w.emit("br i1 %s, label %s.loop, label %s.end", again, label, label)
	w.start(label + ".end")
	w.emit("%s = phi i64 [ %s, %s ], [ %s, %s.loop ]", over, first, before, next, label)
	w.emit("%s = sub nuw nsw i64 %s, %d", after, over, width)
	return after
}

// hide writes hidden, a new value that is v, an i64, but that llc knows nothing of, as C's barrier_var does.
func (w *copyWriter) hide(hidden, v string) {
	w.emit(`%s = call i64 asm sideeffect "", "=r,0"(i64 %s) nounwind`, hidden, v)
}

// reach is where the bytes of a variableOp start: at addr, or, if limit is not 0, by, a value, and after bytes past it. by
// and the number of bytes are then at most limit together.
type reach struct {
	addr, by     string
	after, limit int
}

// reach returns where the size bytes, a value, at a are.
func (w *copyWriter) reach(a address, size string) reach {
	if e, ok := w.elementOf(a.value); ok {
		if length := w.lengthLeft(size, e.index, e.size); length > 0 {
			return reach{addr: e.array, by: w.offsetOf(e), after: e.after, limit: length * e.size}
		}
	}
	return reach{addr: a.value}
}

// within returns the offset from r's addr of the word of width bytes at at, an offset in r. The word is before r's limit,
// but the verifier can't tell, as it doesn't know that the size of what is left of an array depends on where that starts.
func (w *copyWriter) within(r reach, at offset, width int) offset {
	if r.limit == 0 {
		return at
	}
	by := w.name()
	w.sum(by, "i64", at.by, r.by)
	return offset{w.lower(by, r.limit-at.bytes-width), at.bytes + r.after}
}

// inVariable returns ptr, the address of size bytes, as one that the verifier can tell is in the variable it is of, if ptr
// is an element of an array in one.
func (w *copyWriter) inVariable(ptr string, size int) string {
	e, ok := w.elementOf(ptr)
	if !ok {
		return ptr
	}
	variable, at := w.baseOf(e.array)
	last := w.variableSize(variable) - size
	if last < 0 {
		return ptr
	}
	from := w.total(offset{w.offsetOf(e), at + e.after}) // its variable part alone may be negative, as that of i-j+8 is
	return w.add(variable, offset{by: w.lower(from, last)})
}

// lower writes the lower of v, an i64, and most, and returns it.
func (w *copyWriter) lower(v string, most int) string {
	c := &clamp{name: w.name(), typ: "i64", value: v, limits: []limit{{"umin", int64(most)}}, dbg: w.dbg}
	w.write(c.instructions()...)
	return c.name
}
