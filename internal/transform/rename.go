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
	for i := range m.Entries {
		e := &m.Entries[i]
		for _, r := range applied {
			oldRef, newRef := ir.Ref(r.old), ir.Ref(r.new)
			e.Raw = replaceSymbol(e.Raw, oldRef, newRef)
			switch {
			case e.Kind == ir.TopGlobal && e.Global != nil:
				// A modified global is written from its fields, so its initializer's references are renamed too.
				e.Global.Initializer = replaceSymbol(e.Global.Initializer, oldRef, newRef)
				if e.Global.Name == r.old {
					e.Global.Name = r.new
				}
			case e.Kind == ir.TopFunction && e.Function != nil && e.Function.Name == r.old:
				e.Function.Name = r.new
			case e.Kind == ir.TopDeclare && e.Declare != nil && e.Declare.Name == r.old:
				e.Declare.Name = r.new
			}
		}
		if e.Kind == ir.TopFunction && e.Function != nil {
			applyRenamesToFunction(e.Function, applied)
		}
	}
	return errs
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

// applyRenamesToFunction replaces old references with new ones in a function's instructions.
func applyRenamesToFunction(fn *ir.Function, renames []symbolRename) {
	fn.Modified = true
	for _, r := range renames {
		renameInFunction(fn, r)
	}
}

// renameInFunction applies r to a function's define line and all its instructions, handling both AST-modified and
// raw instructions.
func renameInFunction(fn *ir.Function, r symbolRename) {
	fn.Raw = replaceSymbol(fn.Raw, ir.Ref(r.old), ir.Ref(r.new))
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			renameInInstruction(inst, r)
		}
	}
}

// renameInInstruction applies r to an instruction, to its Raw text and its parsed fields alike, so a pass that reads
// the fields after a rename sees the new name whether or not the instruction was modified.
func renameInInstruction(inst *ir.Instruction, r symbolRename) {
	old, new := ir.Ref(r.old), ir.Ref(r.new)
	if !strings.Contains(inst.Raw, old) && !inst.Modified {
		return
	}
	inst.Raw = replaceSymbol(inst.Raw, old, new)
	switch inst.Kind {
	case ir.InstCall:
		if inst.Call != nil {
			if inst.CalleeName() == r.old {
				inst.Call.Callee = r.new
			}
			inst.Call.Args = replaceSymbol(inst.Call.Args, old, new)
		}
	case ir.InstGEP:
		if inst.GEP != nil {
			inst.GEP.Base = replaceSymbol(inst.GEP.Base, old, new)
			for j, idx := range inst.GEP.Indices {
				inst.GEP.Indices[j] = replaceSymbol(idx, old, new)
			}
		}
	}
}

// replaceSymbol replaces each whole-symbol occurrence of old (e.g. "@main.x") in s, leaving longer symbols such as "@main.xy" alone.
func replaceSymbol(s, old, new string) string {
	var b strings.Builder
	for {
		i := strings.Index(s, old)
		if i < 0 {
			if b.Len() == 0 {
				return s
			}
			b.WriteString(s)
			return b.String()
		}
		end := i + len(old)
		b.WriteString(s[:i])
		if end < len(s) && ir.IsIdentChar(s[end]) {
			b.WriteString(old)
		} else {
			b.WriteString(new)
		}
		s = s[end:]
	}
}
