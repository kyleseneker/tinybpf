package transform

import (
	"regexp"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// sanitizeBTFNamesModule makes the DISubprogram of each program and global function describe its symbol, makes DI
// metadata names valid BTF identifiers, and strips pointer names. It names a type as package main's source does, as C
// names a struct: stat for main.stat, and shared_Event for example.com/shared.Event.
func sanitizeBTFNamesModule(m *ir.Module) {
	describeSymbols(m)
	for _, mn := range m.MetadataNodes {
		isType := false
		switch mn.Kind {
		case "DIBasicType", "DIDerivedType", "DICompositeType":
			isType = true
		case "DIGlobalVariable", "DISubprogram":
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
				if isType {
					id = sourceTypeName(id)
				}
				if id = btfIdentifier(id); id != v {
					mn.SetString(field, id)
				}
			}
		}
	}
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

// reTypeNameToken matches a token of a Go type's name between its brackets, commas, spaces, and parentheses, such as
// uint32 or github.com/x/shared.Event.
var reTypeNameToken = regexp.MustCompile(`[\w./~-]+`)

// sourceTypeName returns name, a Go type's name as TinyGo's debug information spells it, which qualifies each
// identifier with its package's import path, with each identifier qualified as package main's source does: stat for
// main.stat, shared.Event for github.com/x/shared.Event, and bpf.Map[uint32, stat] for
// github.com/kyleseneker/tinybpf/bpf.Map[uint32, main.stat].
func sourceTypeName(name string) string {
	return reTypeNameToken.ReplaceAllStringFunc(name, func(tok string) string {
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

// btfIdentifier replaces each character the kernel rejects in a BTF type, function, or variable name with an
// underscore, such as the dots, slashes, and parentheses in Go names.
func btfIdentifier(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '_' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			return r
		}
		return '_'
	}, name)
}
