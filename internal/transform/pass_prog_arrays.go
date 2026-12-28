package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// progArraysField is the index of a bpf.ProgArray's Programs field in its struct.
const progArraysField = 2

// progArraysModule makes each function a bpf.ProgArray holds a program, as the struct-ops pass does the functions a
// struct_ops variable holds, and gives the array that backs its Programs a pointer to each program, which the map-btf
// pass emits as the map's values. It adds the programs to programs, which extract-programs keeps whatever programs the
// build names, since the array refers to them.
func progArraysModule(m *ir.Module, programs programSet) error {
	globals := m.GlobalsByName()
	funcs := m.FunctionsByName()
	var renames []symbolRename
	var errs []error
	for _, g := range m.Globals {
		if globalTypeName(m, g) != bpfPackageProgArray {
			continue
		}
		r, err := lowerProgArray(g, globals, funcs, programs)
		if err != nil {
			errs = append(errs, fmt.Errorf("bpf.ProgArray %s: %w%s", g.Name, err, goLine(globalLoc(m, g))))
		}
		renames = append(renames, r...)
	}
	errs = append(errs, applyRenames(m, renames, "program")...)
	return fail.WrapErrors(diag.StageTransform, errs,
		"give a bpf.ProgArray's Programs functions of package main that take the program's context and are not "+
			"exported, as in Programs: []bpf.Program{0: parse_packet}")
}

// lowerProgArray makes each function g, a bpf.ProgArray, holds a program, and gives the array backing its Programs,
// in place of TinyGo's closure context and function for each, a pointer to the program, or null for an index without
// one, and adds the programs to programs. globals and funcs hold the module's globals and functions by name. It returns
// the renames of the functions' symbols, which drop the main. prefix.
func lowerProgArray(g *ir.Global, globals map[string]*ir.Global, funcs map[string]*ir.Function,
	programs programSet) ([]symbolRename, error) {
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
		old := ir.RefName(ref)
		fn := funcs[old]
		if fn == nil {
			return nil, fmt.Errorf("its Programs[%d], %s, is not a function defined in the program", i, old)
		}
		name, err := programs.add(fn)
		if err != nil {
			return nil, fmt.Errorf("its Programs[%d]: %w", i, err)
		}
		renames = append(renames, symbolRename{old: old, new: name})
		elems[i] = "ptr " + ir.Ref(name)
	}
	backing.Type = fmt.Sprintf("[%d x ptr]", n)
	backing.Initializer = "[" + strings.Join(elems, ", ") + "]"
	return renames, nil
}
