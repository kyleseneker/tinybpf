package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// loadedPointerHint is the hint for reads and writes through pointers that the verifier takes for numbers.
const loadedPointerHint = "the kernel's verifier follows a pointer in a local variable, but not one in a package-level " +
	"variable, in a map, or in an array at an index computed at run time: keep the value there instead of its address, " +
	"look a map's value up each time, and pick one of several pointers or strings with a switch"

// loadedPointersModule fails the build for each read or write through a pointer that the program loads from where the
// verifier doesn't follow pointers: a variable, memory that a helper returns, such as a map's value, or a local array at
// an index that it computes. The verifier takes what is there for a number, and rejects the access at load. It runs after
// opt, which gives a program the pointer it has just stored without a load.
func loadedPointersModule(m *ir.Module) error {
	p := newPlaces(m)
	var errs []error
	seen := make(map[string]bool) // the errors so far, as opt repeats an access that it unrolls or inlines
	for _, fn := range m.Functions {
		f := p.of(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				for _, ptr := range accessedAddresses(inst) {
					from := f.loadedFrom(ptr)
					if from == "" {
						continue
					}
					err := fmt.Errorf("%s uses a pointer that it reads from %s%s", fn.Name, from, goLine(sourceLoc(m, inst)))
					if !seen[err.Error()] {
						seen[err.Error()] = true
						errs = append(errs, err)
					}
				}
			}
		}
	}
	return fail.WrapErrors(diag.StageOpt, errs, loadedPointerHint)
}

// accessedAddresses returns the addresses that inst itself reads or writes at, not those that it gives to a function.
func accessedAddresses(inst *ir.Instruction) []string {
	switch name := inst.CalleeName(); {
	case inst.Op == "load" || inst.Op == "atomicrmw" || inst.Op == "cmpxchg":
		return []string{inst.Operands[0].Value}
	case inst.Op == "store":
		return []string{inst.Operands[1].Value}
	case strings.HasPrefix(name, "llvm.memset."):
		return []string{inst.Call.Arg(0).Value}
	case strings.HasPrefix(name, "llvm.memcpy.") || strings.HasPrefix(name, "llvm.memmove."):
		return []string{inst.Call.Arg(0).Value, inst.Call.Arg(1).Value}
	}
	return nil
}

// loadedFrom describes where the function loads ptr, an address, or the one it is computed from, if the verifier doesn't
// follow a pointer there. It returns "" for any other address.
func (f *placeFinder) loadedFrom(ptr string) string {
	for _, p := range f.elementPlaces(ptr, make(map[string]bool)) {
		load := f.defs[p.root]
		if load == nil || load.Op != "load" {
			continue
		}
		at := load.Operands[0].Value
		for _, from := range f.elementPlaces(at, make(map[string]bool)) {
			switch g := f.globals[ir.RefName(from.root)]; {
			case from.kind == variablePlace && g.Section != ".ksyms": // where the kernel's own pointers are
				return "variable " + g.Name
			case from.kind == objectPlace:
				return "a map's value or other memory from a helper"
			case from.kind == stackPlace && !f.isKnownElement(at, make(map[string]bool)):
				return "a local array at an index computed at run time"
			}
		}
	}
	return ""
}

// elementPlaces returns the places that ptr, an address, may lead to, as placesOf does, and follows an address that is an
// element of a struct, such as a string that the program chooses, to what the element may be. seen holds those it follows.
func (f *placeFinder) elementPlaces(ptr string, seen map[string]bool) []place {
	var places []place
	for _, p := range f.placesOf(ptr) {
		def := f.defs[p.root]
		switch {
		case def == nil || def.Op != "extractvalue":
			places = append(places, p)
		case !seen[p.root]:
			seen[p.root] = true
			for _, v := range elementValues(def, f.defs) {
				places = append(places, f.elementPlaces(v, seen)...)
			}
		}
	}
	return places
}
