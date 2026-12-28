package transform

import (
	"math/bits"
	"slices"
	"strconv"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// places finds what the addresses in a module lead to.
type places struct {
	layout  irLayout
	globals map[string]*ir.Global
}

// newPlaces returns the places of m.
func newPlaces(m *ir.Module) *places {
	return &places{layout: newIRLayout(m), globals: m.GlobalsByName()}
}

// of returns the placeFinder of fn, a function of the module.
func (p *places) of(fn *ir.Function) *placeFinder {
	return &placeFinder{places: p, defs: ssaDefs(fn)}
}

// placeFinder finds what the addresses in a function lead to.
type placeFinder struct {
	*places
	defs      map[string]*ir.Instruction
	multiples map[string]int // phiMultiples', once multipleOf has computed it
}

// address is an address that an instruction is given.
type address struct {
	value  string
	align  int     // as the instruction says
	places []place // where it may lead to
}

// place is memory: what root, a value, points to, or what is offset bytes on, and, unless fixed, a multiple of step more.
type place struct {
	root   string
	kind   placeKind
	align  int // that of what root points to
	offset int
	fixed  bool
	step   int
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
	packetPlace             // the packet of a network program, which has more than one root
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
			align = min(align, p.step)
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

// address returns the address that ptr, an operand of an instruction, is. It aligns the variables that it may lead to for
// the widest loads and stores.
func (f *placeFinder) address(ptr ir.Operand) address {
	a := address{value: ptr.Value, align: ir.Align(ptr.Attrs), places: f.placesOf(ptr.Value)}
	for _, p := range a.places {
		switch p.kind {
		case stackPlace:
			f.defs[p.root].Align = p.align
		case variablePlace:
			f.globals[ir.RefName(p.root)].Align = p.align
		}
	}
	return a
}

// placesOf returns the places that ptr, an address, may lead to.
func (f *placeFinder) placesOf(ptr string) []place {
	w := placeWalk{placeFinder: f, seen: make(map[string]place)}
	w.follow(place{root: ptr, fixed: true, step: 8})
	for i := range w.places {
		if w.varies {
			w.places[i].fixed, w.places[i].step = false, 1
		}
	}
	return w.places
}

// baseOf returns the value that ptr, an address, is a constant number of bytes on from, and that number.
func (f *placeFinder) baseOf(ptr string) (string, int) {
	offset := 0
	for gep := f.definition(ptr); gep != nil && gep.Op == "getelementptr"; gep = f.definition(ptr) {
		by, ok := f.layout.constantOffset(gep)
		if !ok {
			break
		}
		ptr, offset = gep.Operands[0].Value, offset+by
	}
	return ptr, offset
}

// placeWalk finds the places that an address may lead to.
type placeWalk struct {
	*placeFinder
	seen   map[string]place // those followed, by root
	varies bool             // whether one was reached at two offsets, as an address that a loop steps is
	places []place
}

// follow adds the places that p, whose root may be computed from others, leads to.
func (w *placeWalk) follow(p place) {
	if before, ok := w.seen[p.root]; ok {
		w.varies = w.varies || before.offset != p.offset || before.fixed != p.fixed
		return
	}
	w.seen[p.root] = p
	switch def := w.definition(p.root); {
	case def != nil && def.Op == "getelementptr":
		offset, ok := w.layout.constantOffset(def)
		if !ok {
			p.step = min(p.step, w.stepOf(def))
		}
		p.root, p.offset, p.fixed = def.Operands[0].Value, p.offset+offset, p.fixed && ok
		w.follow(p)
	case def != nil && (def.Op == "phi" || def.Op == "select"):
		p.passed = p.passed || def.Op == "phi"
		for _, chosen := range def.Operands {
			if chosen.Type == "ptr" { // not a select's condition
				p.root = chosen.Value
				w.follow(p)
			}
		}
	default:
		p.kind, p.align = w.root(p.root)
		w.places = append(w.places, p)
	}
}

// definition returns the instruction that computes v, also if v is a constant getelementptr, or nil if none does.
func (f *placeFinder) definition(v string) *ir.Instruction {
	if gep, args, ok := strings.Cut(v, "("); ok && strings.HasPrefix(gep, "getelementptr ") {
		return ir.ParseInstruction("  %constant = " + gep + strings.TrimSuffix(args, ")"))
	}
	return f.defs[v]
}

// stepOf returns a power of 2, of up to 8, that what gep, a getelementptr, adds to its base is a multiple of.
func (f *placeFinder) stepOf(gep *ir.Instruction) int {
	typ, err := ir.ParseType(gep.Type)
	if err != nil || len(gep.Operands) != 2 {
		return 1
	}
	size, err := f.layout.size(typ)
	if err != nil {
		return 1
	}
	return alignOf(8, size*f.multipleOf(gep.Operands[1].Value))
}

// multipleOf returns a power of 2, of up to 8, that v, an integer, is a multiple of.
func (f *placeFinder) multipleOf(v string) int {
	if f.multiples == nil {
		f.phiMultiples()
	}
	if n, err := strconv.Atoi(v); err == nil {
		return alignOf(8, n)
	}
	if n, ok := f.multiples[v]; ok {
		return n
	}
	def := f.defs[v]
	if def == nil {
		return 1
	}
	of := def.Operands
	switch def.Op {
	case "mul":
		return min(f.multipleOf(of[0].Value)*f.multipleOf(of[1].Value), 8)
	case "shl":
		by, err := strconv.Atoi(of[1].Value)
		if err != nil {
			return 1
		}
		return min(f.multipleOf(of[0].Value)<<min(by, 3), 8)
	case "add", "zext", "trunc":
	default:
		if of = lowestOf(def); of == nil {
			return 1
		}
	}
	return f.multipleOfAll(of)
}

// multipleOfAll returns a power of 2, of up to 8, that each of ops, integers, is a multiple of.
func (f *placeFinder) multipleOfAll(ops []ir.Operand) int {
	multiple := 8
	for _, op := range ops {
		multiple = min(multiple, f.multipleOf(op.Value))
	}
	return multiple
}

// phiMultiples sets f.multiples to a power of 2, of up to 8, that each phi of the function is a multiple of, by its name.
// A loop computes a phi's next value from its last, so it takes each for a multiple of 8 until one of its values is not.
func (f *placeFinder) phiMultiples() {
	f.multiples = make(map[string]int)
	for name, def := range f.defs {
		if def.Op == "phi" {
			f.multiples[name] = 8
		}
	}
	for changed := true; changed; {
		changed = false
		for name, before := range f.multiples {
			if n := f.multipleOfAll(f.defs[name].Operands); n < before {
				f.multiples[name], changed = n, true
			}
		}
	}
}

// isKnown reports whether v is computed only from constants, as the index of a loop from 0 is, so that the verifier knows
// what it is wherever the program uses it. seen holds the phis it follows.
func (f *placeFinder) isKnown(v string, seen map[string]bool) bool {
	if _, err := strconv.Atoi(v); err == nil || seen[v] {
		return true
	}
	def := f.defs[v]
	if def == nil {
		return false
	}
	of := def.Operands
	switch {
	case def.Op == "phi":
		seen[v] = true
	case def.Op == "select":
		of = of[1:]
	case def.Call != nil && (strings.HasPrefix(def.Call.Callee, "asm ") || minMaxOp(def) != ""):
		of = def.Call.Args
	case !slices.Contains([]string{"add", "sub", "mul", "shl", "lshr", "and", "or", "xor", "zext", "trunc"}, def.Op):
		return false
	}
	return !slices.ContainsFunc(of, func(o ir.Operand) bool { return !f.isKnown(o.Value, seen) })
}

// mayBeBelow reports whether llc may know that v, an integer, is below n. It knows nothing of what is loaded, an argument,
// or the result of a call, unless the program says so. seen holds the phis it follows.
func (f *placeFinder) mayBeBelow(v string, n int, seen map[string]bool) bool {
	if c, err := strconv.Atoi(v); err == nil {
		return c < n
	}
	def := f.defs[v]
	if def == nil {
		return false
	}
	below := func(o ir.Operand) bool { return f.mayBeBelow(o.Value, n, seen) }
	known := func(o ir.Operand) bool { _, err := strconv.Atoi(o.Value); return err == nil }
	switch def.Op {
	case "load":
		return def.Metadata.Get("range") != ""
	case "call":
		return strings.HasPrefix(def.CalleeName(), "llvm.") || strings.Contains(def.Call.RetAttrs, "range(")
	case "and":
		return slices.ContainsFunc(def.Operands, below)
	case "add", "or", "xor": // of a constant too, which llc may add to the address first
		return !slices.ContainsFunc(def.Operands, func(o ir.Operand) bool { return !known(o) && !below(o) })
	case "phi", "select":
		if seen[v] {
			return true
		}
		seen[v] = true
		return !slices.ContainsFunc(def.Operands, func(o ir.Operand) bool { return o.Type != "i1" && !below(o) })
	case "zext", "trunc", "freeze":
		return def.Operands[0].Type == "i1" || below(def.Operands[0])
	}
	return true
}

// element is an address in an array: that of the element at index, a value, of so many bytes, and after bytes more.
type element struct {
	array, index string
	size, after  int
}

// elementOf returns the element that ptr, an address, is, and whether it is one.
func (f *placeFinder) elementOf(ptr string) (element, bool) {
	ptr, after := f.baseOf(ptr)
	gep := f.definition(ptr)
	if gep == nil || gep.Op != "getelementptr" || len(gep.Operands) != 2 {
		return element{}, false
	}
	typ, err := ir.ParseType(gep.Type)
	if err != nil {
		return element{}, false
	}
	size, err := f.layout.size(typ)
	return element{array: gep.Operands[0].Value, index: gep.Operands[1].Value, size: size, after: after}, err == nil
}

// isKnownElement reports whether the verifier knows which element ptr, an address, is of each array it is in, also if ptr
// is one of several. seen holds the phis it follows.
func (f *placeFinder) isKnownElement(ptr string, seen map[string]bool) bool {
	def := f.definition(ptr)
	if def == nil || seen[ptr] {
		return true
	}
	isUnknown := func(ptr string) bool { return !f.isKnownElement(ptr, seen) }
	switch def.Op {
	case "getelementptr":
		return !isUnknown(def.Operands[0].Value) && !slices.ContainsFunc(def.Operands[1:], func(index ir.Operand) bool {
			return !f.isKnown(index.Value, make(map[string]bool))
		})
	case "phi", "select":
		seen[ptr] = true
		return !slices.ContainsFunc(chosenValues(def), isUnknown)
	case "extractvalue":
		seen[ptr] = true
		return !slices.ContainsFunc(elementValues(def, f.defs), isUnknown)
	}
	return true
}

// lengthLeft returns n if size, a number of bytes, is at most n-index elements of so many bytes, and that is not negative,
// or 0 if it finds no such n.
func (f *placeFinder) lengthLeft(size, index string, element int) int {
	def := f.defs[size]
	switch {
	case def == nil:
		return 0
	case lowestOf(def) != nil:
		length := 0
		for _, operand := range lowestOf(def) {
			length = max(length, f.lengthLeft(operand.Value, index, element))
		}
		return length
	case def.Op == "shl" || def.Op == "mul":
		by, err := strconv.Atoi(def.Operands[1].Value)
		if def.Op == "shl" {
			by = 1 << by
		}
		if err == nil && by == element {
			return f.lengthLeft(def.Operands[0].Value, index, 1)
		}
	case def.Op == "sub" && element == 1 && slices.Contains(def.Flags, "nuw"):
		n, err := strconv.Atoi(def.Operands[0].Value)
		from, more := f.constantSum(index)
		subtracted, less := f.constantSum(def.Operands[1].Value)
		if err == nil && from == subtracted {
			return max(n-less+more, 0)
		}
	}
	return 0
}

// constantSum returns the value and the constant that v, an integer, is the sum of: v and 0 unless an add that doesn't wrap
// computes it.
func (f *placeFinder) constantSum(v string) (string, int) {
	def := f.defs[v]
	isSum := def != nil && (def.Op == "add" && slices.Contains(def.Flags, "nuw") ||
		def.Op == "or" && slices.Contains(def.Flags, "disjoint"))
	if isSum {
		if n, err := strconv.Atoi(def.Operands[1].Value); err == nil && n >= 0 {
			return def.Operands[0].Value, n
		}
	}
	return v, 0
}

// root returns what v, the root of a place, points to the start of, and its alignment, or, if it is a variable of the
// program, the one that address gives it: 8 bytes for a local one, and as many of 8 as it has for a global one.
func (f *placeFinder) root(v string) (placeKind, int) {
	if g := f.globals[ir.RefName(v)]; g != nil {
		return variablePlace, f.widest(g)
	}
	switch def := f.defs[v]; {
	case def != nil && def.Op == "alloca":
		return stackPlace, max(def.Align, 8)
	case def != nil && def.Call != nil && def.Call.Indirect:
		if id, ok := calleeHelperID(def.Call.Callee); ok && objectHelpers[bpfHelperNames[id]] {
			return objectPlace, 8
		}
	case def != nil && def.Op == "inttoptr" && f.narrow(def.Operands[0].Value, make(map[string]bool)):
		return packetPlace, 1
	}
	return unknownPlace, 1
}

// isOnStack reports whether v, the root of a place, is a local variable.
func (f *placeFinder) isOnStack(v string) bool {
	kind, _ := f.root(v)
	return kind == stackPlace
}

// narrow reports whether v, an integer, is computed from none of more than 32 bits, which the kernel gives a program the
// addresses of its packet in, and no others. seen holds the phis it follows.
func (f *placeFinder) narrow(v string, seen map[string]bool) bool {
	if _, err := strconv.Atoi(v); err == nil || seen[v] {
		return true
	}
	switch def := f.defs[v]; {
	case def != nil && def.Op == "zext":
		return true
	case def != nil && (def.Op == "phi" || def.Op == "add"):
		seen[v] = true
		return !slices.ContainsFunc(def.Operands, func(o ir.Operand) bool { return !f.narrow(o.Value, seen) })
	}
	return false
}

// variableSize returns the size in bytes of the variable that v, the root of a place, is, or 0 if it is none.
func (f *placeFinder) variableSize(v string) int {
	typ := ""
	if g := f.globals[ir.RefName(v)]; g != nil {
		typ = g.Type
	} else if def := f.defs[v]; def != nil && def.Op == "alloca" && len(def.Operands) == 0 {
		typ = def.Type
	}
	parsed, err := ir.ParseType(typ)
	if err != nil {
		return 0
	}
	size, err := f.layout.size(parsed)
	if err != nil {
		return 0
	}
	return size
}

// widest returns the alignment of g, or, if the program defines it and may write it, of at least as many of 8 bytes as it
// has.
func (p *places) widest(g *ir.Global) int {
	typ, err := ir.ParseType(g.Type)
	if err != nil || g.Initializer == "" || strings.Contains(g.Linkage, "constant") {
		return g.Align
	}
	size, err := p.layout.size(typ)
	if err != nil || size == 0 {
		return g.Align
	}
	return max(g.Align, 1<<(bits.Len(uint(min(size, 8)))-1))
}
