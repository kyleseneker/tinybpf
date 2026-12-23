package transform

import (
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
func (f *placeFinder) address(ptr ir.Operand) address {
	w := placeWalk{placeFinder: f, seen: make(map[string]place)}
	w.follow(place{root: ptr.Value, fixed: true})
	for i := range w.places {
		w.places[i].fixed = w.places[i].fixed && !w.varies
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

// root returns what v, the root of a place, points to the start of, and its alignment. It aligns a local variable to 8
// bytes, for the widest loads and stores.
func (f *placeFinder) root(v string) (placeKind, int) {
	if g := f.globals[ir.RefName(v)]; g != nil {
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
	}
	return unknownPlace, 1
}
