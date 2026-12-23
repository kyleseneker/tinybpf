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
	defs map[string]*ir.Instruction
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

// address returns the address that ptr, an operand of an instruction, is.
func (f *placeFinder) address(ptr ir.Operand) address {
	w := placeWalk{placeFinder: f, seen: make(map[string]place)}
	w.follow(place{root: ptr.Value, fixed: true, step: 8})
	for i := range w.places {
		if w.varies {
			w.places[i].fixed, w.places[i].step = false, 1
		}
	}
	return address{value: ptr.Value, align: ir.Align(ptr.Attrs), places: w.places}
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
	return alignOf(8, size*f.multipleOf(gep.Operands[1].Value, make(map[string]bool)))
}

// multipleOf returns a power of 2, of up to 8, that v, an integer, is a multiple of. seen holds the phis it follows.
func (f *placeFinder) multipleOf(v string, seen map[string]bool) int {
	if n, err := strconv.Atoi(v); err == nil {
		return alignOf(8, n)
	}
	if seen[v] {
		return 8 // as far as v's other values are
	}
	def := f.defs[v]
	if def == nil {
		return 1
	}
	of := def.Operands
	switch def.Op {
	case "phi":
		seen[v] = true
	case "mul":
		return min(f.multipleOf(of[0].Value, seen)*f.multipleOf(of[1].Value, seen), 8)
	case "shl":
		by, err := strconv.Atoi(of[1].Value)
		if err != nil {
			return 1
		}
		return min(f.multipleOf(of[0].Value, seen)<<min(by, 3), 8)
	case "add", "zext", "trunc":
	default:
		if of = lowestOf(def); of == nil {
			return 1
		}
	}
	multiple := 8
	for _, operand := range of {
		multiple = min(multiple, f.multipleOf(operand.Value, seen))
	}
	return multiple
}

// element is an address in an array: that of the element at index, a value, of so many bytes, and after bytes more.
type element struct {
	array, index string
	size, after  int
}

// elementOf returns the element that ptr, an address, is, and whether it is one.
func (f *placeFinder) elementOf(ptr string) (element, bool) {
	after := 0
	for gep := f.definition(ptr); gep != nil && gep.Op == "getelementptr"; gep = f.definition(gep.Operands[0].Value) {
		if offset, ok := f.layout.constantOffset(gep); ok {
			after += offset
			continue
		}
		typ, err := ir.ParseType(gep.Type)
		if err != nil || len(gep.Operands) != 2 {
			break
		}
		size, err := f.layout.size(typ)
		return element{array: gep.Operands[0].Value, index: gep.Operands[1].Value, size: size, after: after}, err == nil
	}
	return element{}, false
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

// root returns what v, the root of a place, points to the start of, and its alignment. It aligns the program's variables
// for the widest loads and stores: a local one to 8 bytes, and a global one to as many of 8 as it has.
func (f *placeFinder) root(v string) (placeKind, int) {
	if g := f.globals[ir.RefName(v)]; g != nil {
		f.widen(g)
		return variablePlace, g.Align
	}
	switch def := f.defs[v]; {
	case def != nil && def.Op == "alloca":
		def.Align = max(def.Align, 8)
		return stackPlace, def.Align
	case def != nil && def.Call != nil && def.Call.Indirect:
		if id, ok := calleeHelperID(def.Call.Callee); ok && objectHelpers[bpfHelperNames[id]] {
			return objectPlace, 8
		}
	case def != nil && def.Op == "inttoptr" && f.narrow(def.Operands[0].Value, make(map[string]bool)):
		return packetPlace, 1
	}
	return unknownPlace, 1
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

// widen aligns g, if the program defines it and may write it, to as many of 8 bytes as it has.
func (p *places) widen(g *ir.Global) {
	typ, err := ir.ParseType(g.Type)
	if err != nil || g.Initializer == "" || strings.Contains(g.Linkage, "constant") {
		return
	}
	if size, err := p.layout.size(typ); err == nil && size > 0 {
		g.Align = max(g.Align, 1<<(bits.Len(uint(min(size, 8)))-1))
	}
}
