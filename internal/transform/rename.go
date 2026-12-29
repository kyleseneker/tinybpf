package transform

import (
	"fmt"

	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/object"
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
		if fn := m.Entries[i].Function; fn != nil {
			renameInFunction(fn, names)
			continue
		}
		text := m.EntryText(i)
		if renamed := ir.RenameRefs(text, names); renamed != text {
			if err := m.SetEntryText(i, renamed); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}

// renameInFunction renames fn, by names, which maps old names to new ones, and the references in its instructions,
// each in place, so a pass that holds one holds it renamed. Its define line refers to nothing but its name.
func renameInFunction(fn *ir.Function, names map[string]string) {
	if name, ok := names[fn.Name]; ok {
		fn.Name = name
	}
	for _, block := range fn.Blocks {
		for _, inst := range block.Instructions {
			text := inst.String()
			if renamed := ir.RenameRefs(text, names); renamed != text {
				inst.SetText(renamed)
			}
		}
	}
}

// checkRenames returns the renames that change a symbol's name, each once, and an error for each whose new name the
// kernel rejects, even if it is the old one, another symbol of m has, or an earlier rename takes. kind names the renamed
// symbols in errors, such as "map".
func checkRenames(m *ir.Module, renames []symbolRename, kind string) ([]symbolRename, []error) {
	taken := symbolNames(m) // and each renamed symbol's new name, mapped to its old one
	seen := make(map[symbolRename]bool, len(renames))
	var checked []symbolRename
	var errs []error
	for _, r := range renames {
		if seen[r] {
			continue
		}
		seen[r] = true
		other, ok := taken[r.new]
		switch {
		case !object.ValidBTFIdentifier(r.new):
			errs = append(errs, fmt.Errorf("%s %s has a name the kernel rejects: it takes up to %d of the letters a to z "+
				"and A to Z, digits, and underscores", kind, r.new, object.BTFMaxNameLen))
		case r.new == r.old:
		case ok:
			errs = append(errs, fmt.Errorf("%s %s and %s would both be named %s in the object", kind, r.old, other, r.new))
		default:
			taken[r.new] = r.old
			checked = append(checked, r)
		}
	}
	return checked, errs
}
