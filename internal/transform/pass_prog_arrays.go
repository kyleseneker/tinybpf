package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// progArraysField is the index of a bpf.ProgArray's Programs field in its struct.
const progArraysField = 2

// progArraysModule makes each function a bpf.ProgArray holds a program, as the struct-ops pass does the functions a
// struct_ops variable holds, and gives the array that backs its Programs a pointer to each program, which the map-btf
// pass emits as the map's values. It returns the programs, which extract-programs, the pass after it, keeps whatever
// programs the build names, since the array refers to them.
func progArraysModule(m *ir.Module) ([]string, error) {
	globals := make(map[string]*ir.Global, len(m.Globals))
	for _, g := range m.Globals {
		globals[g.Name] = g
	}
	funcs := make(map[string]*ir.Function, len(m.Functions))
	for _, fn := range m.Functions {
		funcs[fn.Name] = fn
	}
	metaByID := metadataByID(m)
	var renames []symbolRename
	var programs []string
	var errs []error
	for _, g := range m.Globals {
		if g.Type != bpfPackageProgArray {
			continue
		}
		r, err := lowerProgArray(g, globals, funcs, metaByID)
		if err != nil {
			errs = append(errs, fmt.Errorf("bpf.ProgArray %s: %w", g.Name, err))
		}
		renames = append(renames, r...)
		for _, rn := range r {
			programs = append(programs, symbolName(rn.newRef))
		}
	}
	applyRenames(m, renames)
	return programs, diag.WrapErrors(diag.StageTransform, "prog-arrays", errs,
		"give a bpf.ProgArray's Programs functions of package main that take the program's context and are not "+
			"exported, as in Programs: []bpf.Program{0: parse_packet}")
}

// lowerProgArray makes each function g, a bpf.ProgArray, holds a program, and gives the array backing its Programs,
// in place of TinyGo's closure context and function for each, a pointer to the program, or null for an index without
// one. globals and funcs hold the module's globals and functions by name. It returns the renames of the functions'
// symbols, which drop the main. prefix.
func lowerProgArray(g *ir.Global, globals map[string]*ir.Global, funcs map[string]*ir.Function,
	metaByID map[int]*ir.MetadataNode) ([]symbolRename, error) {
	backing, n, err := sliceBacking(g, progArraysField, globals)
	if err != nil || backing == nil {
		return nil, err
	}
	words, err := pointerWords(backing.Type, backing.Initializer)
	if err != nil {
		return nil, fmt.Errorf("its Programs: %w", err)
	}
	// TinyGo's value of a function is its closure context, then the function.
	if len(words) < 2*n {
		return nil, fmt.Errorf("its Programs hold %d pointers, not the %d of %d functions", len(words), 2*n, n)
	}
	elems := make([]string, n)
	var renames []symbolRename
	for i := range n {
		ref := words[2*i+1]
		if ref == "null" {
			elems[i] = "ptr null"
			continue
		}
		fn := funcs[symbolName(ref)]
		if fn == nil {
			return nil, fmt.Errorf("its Programs[%d], %s, is not a function defined in the program", i, ref)
		}
		name, err := makeProgram(fn, metaByID)
		if err != nil {
			return nil, fmt.Errorf("its Programs[%d]: %w", i, err)
		}
		renames = append(renames, symbolRename{oldRef: ref, newRef: "@" + name})
		elems[i] = "ptr @" + name
	}
	backing.Type = fmt.Sprintf("[%d x ptr]", n)
	backing.Initializer = "[" + strings.Join(elems, ", ") + "]"
	backing.Modified = true
	return renames, nil
}
