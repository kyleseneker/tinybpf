package transform

import (
	"fmt"
	"strconv"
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

// typeName returns the name of a Go type, such as main.stats, from its debug type, the node of m that ref refers to, or
// "" if it has none. LLVM's name for the type, irType, does not tell, as its linker gives the structs of one layout in
// different packages the same one. It is what typeName returns without debug info.
func typeName(m *ir.Module, ref, irType string) string {
	switch t := m.Meta(ref); {
	case t == nil:
		return ir.LocalName(irType)
	case t.Fields["tag"] == "DW_TAG_typedef":
		return t.Fields["name"]
	}
	return ""
}

// globalType returns the reference to the debug type of g, a global of m, or "" if it has none.
func globalType(m *ir.Module, g *ir.Global) string {
	if gv, err := globalVar(m, g); err == nil && gv != nil {
		return gv.Fields["type"]
	}
	return ""
}

// globalTypeName returns the name of the Go type of g, a global of m, as typeName does.
func globalTypeName(m *ir.Module, g *ir.Global) string {
	return typeName(m, globalType(m, g), g.Type)
}

// location returns the DILocation of inst, an instruction of m or a debug record, which has it as its last operand, or
// nil.
func location(m *ir.Module, inst *ir.Instruction) *ir.MetadataNode {
	ref := inst.Metadata.Get("dbg")
	if inst.DebugRecord() && len(inst.Operands) > 0 {
		ref = inst.Operands[len(inst.Operands)-1].Value
	}
	if loc := m.Meta(ref); loc != nil && loc.Kind == "DILocation" {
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
// map's Lookup, or from TinyGo's runtime, such as a comparison of strings, is located where it was inlined, in the
// program's code.
func sourceLoc(m *ir.Module, inst *ir.Instruction) string {
	loc := location(m, inst)
	seen := make(map[*ir.MetadataNode]bool)
	for loc != nil && !seen[loc] && loc.Fields["inlinedAt"] != "" && isLibraryFunc(locSubprogram(m, loc)) {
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
	return subprogramLoc(m, subprogram(m, fn))
}

// subprogramLoc returns the file and line of sp, a DISubprogram of m or nil, or "" if it has none.
func subprogramLoc(m *ir.Module, sp *ir.MetadataNode) string {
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

// isLibraryFunc reports whether sp, a DISubprogram, is a function or method of the bpf package or of TinyGo's runtime, by
// its Go name or the BTF identifier that btf-names makes of it.
func isLibraryFunc(sp *ir.MetadataNode) bool {
	if sp == nil {
		return false
	}
	name, symbol := sp.Fields["name"]+" "+sp.Fields["linkageName"], sp.Fields["linkageName"]
	return strings.Contains(name, bpfPackage+".") || strings.Contains(name, btfIdentifier(bpfPackage)+"_") ||
		strings.HasPrefix(symbol, "runtime.") || strings.HasPrefix(symbol, "runtime_")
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

// isArrayType reports whether t, a debug type or nil, is an array's.
func isArrayType(t *ir.MetadataNode) bool {
	return t != nil && t.Kind == "DICompositeType" && t.Fields["tag"] == "DW_TAG_array_type"
}

// arrayStruct returns what array, an array type of m, holds: its elements' type, or, if they are arrays, theirs.
func arrayStruct(m *ir.Module, array *ir.MetadataNode) *ir.MetadataNode {
	t := array
	for isArrayType(t) {
		t = resolveTypedefs(m, m.Meta(t.Fields["baseType"]))
	}
	return t
}

// resolveTypedefs follows typedefs from n, a type of m, to the type they name.
func resolveTypedefs(m *ir.Module, n *ir.MetadataNode) *ir.MetadataNode {
	for n != nil && n.Kind == "DIDerivedType" && n.Fields["tag"] == "DW_TAG_typedef" {
		n = m.Meta(n.Fields["baseType"])
	}
	return n
}

// prototype returns references to the debug types of the function of m whose DISubprogram is sp, as func-btf describes
// it: its result's, or null, then each parameter's.
func prototype(m *ir.Module, sp *ir.MetadataNode) []string {
	types, _ := m.Tuple(m.Meta(sp.Fields["type"]).Fields["types"])
	return types
}

// paramVariables returns the variables of m that describe the parameters of the function whose DISubprogram is sp, by
// their number, from 1. func-btf gives each parameter one.
func paramVariables(m *ir.Module, sp *ir.MetadataNode) map[int]*ir.MetadataNode {
	vars := make(map[int]*ir.MetadataNode)
	retained, _ := m.Tuple(sp.Fields["retainedNodes"])
	for _, ref := range retained {
		if v := m.Meta(ref); v != nil && v.Kind == "DILocalVariable" {
			if arg, err := strconv.Atoi(v.Fields["arg"]); err == nil {
				vars[arg] = v
			}
		}
	}
	return vars
}

// checkScalarParams returns an error if a parameter of the function whose DISubprogram is sp is neither an integer nor a
// pointer, which are what a register holds.
func checkScalarParams(m *ir.Module, sp *ir.MetadataNode) error {
	types := prototype(m, sp)
	for i := 1; i < len(types); i++ {
		typ := resolveTypedefs(m, m.Meta(types[i]))
		isInteger := typ.Kind == "DIBasicType" && !strings.HasSuffix(typ.Fields["encoding"], "_float")
		if !isInteger && typ.Fields["tag"] != "DW_TAG_pointer_type" {
			return fmt.Errorf("its parameter %s is %s, not an integer or a pointer",
				paramVariables(m, sp)[i].Fields["name"], describeType(m, types[i]))
		}
	}
	return nil
}

// describeType describes the type of m that ref refers to, one that is no integer or pointer, for an error, as "a
// stat", "an array", or "a function", which TinyGo gives no name.
func describeType(m *ir.Module, ref string) string {
	typ := m.Meta(ref)
	switch {
	case typ.Fields["name"] != "":
		return "a " + sourceName(typ.Fields["name"])
	case typ.Fields["tag"] == "DW_TAG_array_type":
		return "an array"
	}
	return "a function"
}
