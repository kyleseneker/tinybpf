package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// symbolRename renames the global, function, or declaration named old, such as main.events, to new.
type symbolRename struct {
	old string
	new string
}

// symbolNames returns the names of m's globals, functions, and declarations, each mapped to itself.
func symbolNames(m *ir.Module) map[string]string {
	names := make(map[string]string)
	for _, e := range m.Entries {
		switch {
		case e.Kind == ir.TopGlobal && e.Global != nil:
			names[e.Global.Name] = e.Global.Name
		case e.Kind == ir.TopFunction && e.Function != nil:
			names[e.Function.Name] = e.Function.Name
		case e.Kind == ir.TopDeclare && e.Declare != nil:
			names[e.Declare.Name] = e.Declare.Name
		}
	}
	return names
}

// goNameRenames returns a rename of each of globals to its Go name, as C names a symbol for its variable: events for
// main.events, and Counts for example.com/pkg.Counts.
func goNameRenames(globals []*ir.Global) []symbolRename {
	var renames []symbolRename
	for _, g := range globals {
		if short := goName(g.Name); short != "" {
			renames = append(renames, symbolRename{old: g.Name, new: short})
		}
	}
	return renames
}

// goName returns the Go name of sym, the symbol of a package-level variable or function: count for main.count and for
// example.com/pkg.count.
func goName(sym string) string {
	sym = sym[strings.LastIndexByte(sym, '/')+1:]
	return sym[strings.IndexByte(sym, '.')+1:]
}

// applyRenames renames symbols of m, each one's definition and references, and returns an error, in place of a
// rename, for each that checkRenames rejects. kind names the renamed symbols in errors, such as "map".
func applyRenames(m *ir.Module, renames []symbolRename, kind string) []error {
	applied, errs := checkRenames(m, renames, kind)
	if len(applied) == 0 {
		return errs
	}
	names := make(map[string]string, len(applied)) // old name -> new
	for _, r := range applied {
		names[r.old] = r.new
	}
	for i := range m.Entries {
		e := &m.Entries[i]
		e.Raw = ir.RenameRefs(e.Raw, names)
		switch {
		case e.Kind == ir.TopGlobal && e.Global != nil:
			// A modified global is written from its fields, so its initializer's references are renamed too.
			e.Global.Initializer = ir.RenameRefs(e.Global.Initializer, names)
			renameSymbol(&e.Global.Name, names)
		case e.Kind == ir.TopFunction && e.Function != nil:
			renameSymbol(&e.Function.Name, names)
			renameInFunction(e.Function, names)
		case e.Kind == ir.TopDeclare && e.Declare != nil:
			renameSymbol(&e.Declare.Name, names)
		}
	}
	return errs
}

// renameSymbol sets *name to its new name, if names renames it.
func renameSymbol(name *string, names map[string]string) {
	if n, ok := names[*name]; ok {
		*name = n
	}
}

// checkRenames returns the renames that change a symbol's name, each once, and an error for each whose new name
// another symbol of m has or an earlier rename takes. kind names the renamed symbols in errors, such as "map".
func checkRenames(m *ir.Module, renames []symbolRename, kind string) ([]symbolRename, []error) {
	taken := symbolNames(m) // and each renamed symbol's new name, mapped to its old one
	var checked []symbolRename
	var errs []error
	for _, r := range renames {
		other, ok := taken[r.new]
		switch {
		case r.new == r.old || ok && other == r.old:
		case ok:
			errs = append(errs, fmt.Errorf("%s %s and %s would both be named %s in the object", kind, r.old, other, r.new))
		default:
			taken[r.new] = r.old
			checked = append(checked, r)
		}
	}
	return checked, errs
}

// renameInFunction renames references in a function's define line and instructions, by names, which maps old names
// to new ones.
func renameInFunction(fn *ir.Function, names map[string]string) {
	fn.Raw = ir.RenameRefs(fn.Raw, names)
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			renameInInstruction(inst, names)
		}
	}
}

// renameInInstruction renames references in an instruction, by names, which maps old names to new ones: in its text,
// from which an unmodified instruction is parsed again, and in a modified one's fields, from which it is written.
func renameInInstruction(inst *ir.Instruction, names map[string]string) {
	raw := ir.RenameRefs(inst.Raw, names)
	if !inst.Modified {
		if raw != inst.Raw {
			inst.SetText(raw)
		}
		return
	}
	inst.Raw = raw
	switch {
	case inst.Call != nil:
		if !inst.Call.Indirect {
			renameSymbol(&inst.Call.Callee, names)
		}
		inst.Call.Args = ir.RenameRefs(inst.Call.Args, names)
	case inst.GEP != nil:
		inst.GEP.Base = ir.RenameRefs(inst.GEP.Base, names)
		for j, idx := range inst.GEP.Indices {
			inst.GEP.Indices[j] = ir.RenameRefs(idx, names)
		}
	}
}
