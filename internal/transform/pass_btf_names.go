package transform

import (
	"regexp"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
	"github.com/kyleseneker/tinybpf/internal/object"
)

// sanitizeBTFNamesModule makes the DISubprogram of each program and global function describe its symbol, makes DI
// metadata names valid BTF identifiers, and strips pointer names. It names a type, and a variable, as package main's
// source does, as C names a struct: stat for main.stat, and shared_Event for example.com/shared.Event. It fails for two
// variables of one name.
func sanitizeBTFNamesModule(m *ir.Module) error {
	describeSymbols(m)
	errs := nameVariables(m)
	for _, mn := range m.MetadataNodes {
		qualified := false
		switch mn.Kind {
		case "DIBasicType", "DIDerivedType", "DICompositeType", "DIGlobalVariable":
			qualified = true
		case "DISubprogram":
		default:
			continue
		}
		if mn.Kind == "DIDerivedType" && mn.Fields["tag"] == "DW_TAG_pointer_type" {
			mn.DeleteField("name")
			continue
		}
		for _, field := range []string{"name", "linkageName"} {
			if v, ok := mn.Fields[field]; ok {
				id := v
				if qualified {
					id = sourceName(id)
				}
				if id = btfIdentifier(id); id != v {
					mn.SetString(field, id)
				}
			}
		}
	}
	return fail.WrapErrors(diag.StageTransform, errs, "a variable of a package other than main is named for the last "+
		"part of its import path and its Go name in the object: give it another name")
}

// nameVariables names the symbol of each variable of a package other than main, whose variables have their Go names by
// now, as its debug information is named, since llc names a variable's BTF for its symbol.
func nameVariables(m *ir.Module) []error {
	var renames []symbolRename
	for _, g := range m.Globals {
		if pkg, _ := symbolPackage(g.Name); pkg != "" && object.IsDataSection(g.Section) {
			renames = append(renames, symbolRename{old: g.Name, new: btfIdentifier(sourceName(g.Name))})
		}
	}
	return applyRenames(m, renames, "variable")
}

// describeSymbols makes the DISubprogram of each program and global function describe its symbol, as clang's does: it
// has the symbol's name, by which freplace programs and fentry programs on BPF programs find its BTF function, and is
// not local to the unit, as TinyGo describes every function, so that its BTF function is global.
func describeSymbols(m *ir.Module) {
	for _, fn := range m.Functions {
		if !isProgram(fn) && !isGlobalFunc(fn) {
			continue
		}
		sp := subprogram(m, fn)
		if sp == nil {
			continue
		}
		if sp.Fields["name"] != fn.Name {
			sp.SetString("name", fn.Name)
			sp.SetString("linkageName", fn.Name)
		}
		if flags, ok := strings.CutPrefix(sp.Fields["spFlags"], "DISPFlagLocalToUnit | "); ok {
			sp.SetValue("spFlags", flags)
		}
	}
}

// reNameToken matches a token of a Go type's or variable's name between its brackets, commas, spaces, and parentheses,
// such as uint32 or github.com/x/shared.Event.
var reNameToken = regexp.MustCompile(`[\w./~-]+`)

// sourceName returns name, a Go type's or variable's name as TinyGo's debug information spells it, which qualifies each
// identifier with its package's import path, with each identifier qualified as package main's source does: stat for
// main.stat, shared.Event for github.com/x/shared.Event, and bpf.Map[uint32, stat] for
// github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stat].
func sourceName(name string) string {
	return reNameToken.ReplaceAllStringFunc(name, func(tok string) string {
		dot := strings.LastIndexByte(tok, '.')
		if dot < 0 {
			return tok
		}
		path, ident := tok[:dot], tok[dot+1:]
		if pkg := path[strings.LastIndexByte(path, '/')+1:]; pkg != "main" {
			return pkg + "." + ident
		}
		return ident
	})
}

// btfIdentifier returns name, a type's, function's, or variable's, as the kernel takes one in BTF: with an underscore for
// each character it rejects, such as the dots, slashes, and parentheses in Go names, and cut to the length it takes.
func btfIdentifier(name string) string {
	id := strings.Map(func(r rune) rune {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, name)
	return id[:min(len(id), object.BTFMaxNameLen)]
}
