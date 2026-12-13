package transform

import (
	"fmt"
	"strings"

	"github.com/kyleseneker/tinybpf/internal/ir"
)

// compileUnit returns m's DICompileUnit, or nil without debug info.
func compileUnit(m *ir.Module) *ir.MetadataNode {
	for _, nm := range m.NamedMetadata {
		if nm.Name == "llvm.dbg.cu" && len(nm.Refs) > 0 {
			return m.Meta(nm.Refs[0])
		}
	}
	return nil
}

// subprogram returns the DISubprogram of fn, a function of m, or nil without debug info.
func subprogram(m *ir.Module, fn *ir.Function) *ir.MetadataNode {
	if sp := m.Meta(fn.Metadata.Get("dbg")); sp != nil && sp.Kind == "DISubprogram" {
		return sp
	}
	return nil
}

// globalVar returns the DIGlobalVariable that the !dbg attachment of g, a global of m, describes, or nil without
// debug info.
func globalVar(m *ir.Module, g *ir.Global) (*ir.MetadataNode, error) {
	if g == nil {
		return nil, nil
	}
	dbg := g.Metadata.Get("dbg")
	if dbg == "" {
		return nil, nil
	}
	gve := m.Meta(dbg)
	if gve == nil || gve.Kind != "DIGlobalVariableExpression" {
		return nil, fmt.Errorf("!dbg %s is not a DIGlobalVariableExpression", dbg)
	}
	gv := m.Meta(gve.Fields["var"])
	if gv == nil || gv.Kind != "DIGlobalVariable" {
		return nil, fmt.Errorf("%s var %q is not a DIGlobalVariable", dbg, gve.Fields["var"])
	}
	return gv, nil
}

// location returns the DILocation attached to inst, an instruction of m, or nil.
func location(m *ir.Module, inst *ir.Instruction) *ir.MetadataNode {
	if loc := m.Meta(inst.Metadata.Get("dbg")); loc != nil && loc.Kind == "DILocation" {
		return loc
	}
	return nil
}

// dbgAttachment returns inst's debug location as an attachment to append to an instruction, such as ", !dbg !5", or
// "" if it has none.
func dbgAttachment(inst *ir.Instruction) string {
	if dbg := inst.Metadata.Get("dbg"); dbg != "" {
		return ", !dbg " + dbg
	}
	return ""
}

// scopes returns the scopes of m that enclose loc, a DILocation, innermost first: its lexical blocks, then their
// DISubprogram.
func scopes(m *ir.Module, loc *ir.MetadataNode) []*ir.MetadataNode {
	var chain []*ir.MetadataNode
	seen := make(map[*ir.MetadataNode]bool)
	for s := m.Meta(loc.Fields["scope"]); s != nil && !seen[s]; s = m.Meta(s.Fields["scope"]) {
		seen[s] = true
		chain = append(chain, s)
		if s.Kind == "DISubprogram" {
			break
		}
	}
	return chain
}

// locSubprogram returns the DISubprogram that encloses loc, a DILocation of m, or nil.
func locSubprogram(m *ir.Module, loc *ir.MetadataNode) *ir.MetadataNode {
	if chain := scopes(m, loc); len(chain) > 0 && chain[len(chain)-1].Kind == "DISubprogram" {
		return chain[len(chain)-1]
	}
	return nil
}

// goLine returns " (<loc>)", for an error to give the Go line loc, such as prog.go:12, after the problem it names
// and before any advice, or "" if loc is "".
func goLine(loc string) string {
	if loc == "" {
		return ""
	}
	return " (" + loc + ")"
}

// sourceLoc returns "<file>:<line>" for the debug location of inst, an instruction of m, or "" if it has none that
// resolves to a file: the file of the innermost scope that has one. Code opt inlined from the bpf package, such as a
// map's Lookup, is located where it was inlined, in the program's code.
func sourceLoc(m *ir.Module, inst *ir.Instruction) string {
	loc := location(m, inst)
	seen := make(map[*ir.MetadataNode]bool)
	for loc != nil && !seen[loc] && loc.Fields["inlinedAt"] != "" && isBPFPackageFunc(locSubprogram(m, loc)) {
		seen[loc] = true
		loc = m.Meta(loc.Fields["inlinedAt"])
	}
	if loc == nil || loc.Kind != "DILocation" {
		return ""
	}
	for _, s := range scopes(m, loc) {
		if f := fileOf(m, s); f != nil {
			return fileLine(f, loc.Fields["line"])
		}
	}
	return ""
}

// funcLoc returns the file and line where fn, a function of m, is declared, such as "prog.go:12", from its debug
// information, or "" without it.
func funcLoc(m *ir.Module, fn *ir.Function) string {
	sp := subprogram(m, fn)
	if sp == nil || sp.Fields["line"] == "" {
		return ""
	}
	return fileLine(fileOf(m, sp), sp.Fields["line"])
}

// globalLoc returns the file and line where g, a Go variable of m, is declared, such as "prog.go:12", from its debug
// information, or "" without it.
func globalLoc(m *ir.Module, g *ir.Global) string {
	gv, err := globalVar(m, g)
	if err != nil || gv == nil || gv.Fields["line"] == "" {
		return ""
	}
	return fileLine(fileOf(m, gv), gv.Fields["line"])
}

// fileOf returns the DIFile of n, a scope or variable of m, or nil if it names none.
func fileOf(m *ir.Module, n *ir.MetadataNode) *ir.MetadataNode {
	if f := m.Meta(n.Fields["file"]); f != nil && f.Kind == "DIFile" {
		return f
	}
	return nil
}

// fileLine returns "<file>:<line>" for line of file, a DIFile, with the file's name decoded from LLVM's escapes, or ""
// if file names none.
func fileLine(file *ir.MetadataNode, line string) string {
	if file == nil || file.Fields["filename"] == "" {
		return ""
	}
	return unescapeLLVMString(file.Fields["filename"]) + ":" + line
}

// isBPFPackageFunc reports whether sp, a DISubprogram, is a function or method of the bpf package, by its Go name or
// the name map-btf makes a BTF identifier of.
func isBPFPackageFunc(sp *ir.MetadataNode) bool {
	if sp == nil {
		return false
	}
	name := sp.Fields["name"] + " " + sp.Fields["linkageName"]
	return strings.Contains(name, bpfPackage+".") || strings.Contains(name, btfIdentifier(bpfPackage)+"_")
}

// elements returns the elements of comp, a composite type of m: a struct's members, or an array's subranges.
func elements(m *ir.Module, comp *ir.MetadataNode) []*ir.MetadataNode {
	refs, _ := m.Tuple(comp.Fields["elements"])
	nodes := make([]*ir.MetadataNode, 0, len(refs))
	for _, ref := range refs {
		if mn := m.Meta(ref); mn != nil {
			nodes = append(nodes, mn)
		}
	}
	return nodes
}

// resolveTypedefs follows typedefs from n, a type of m, to the type they name.
func resolveTypedefs(m *ir.Module, n *ir.MetadataNode) *ir.MetadataNode {
	for n != nil && n.Kind == "DIDerivedType" && n.Fields["tag"] == "DW_TAG_typedef" {
		n = m.Meta(n.Fields["baseType"])
	}
	return n
}
