package transform

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// unclaimedCallHint is the hint for calls to functions without a body that no pass recognized.
const unclaimedCallHint = "a function without a body must be a helper of the bpf package " +
	"(github.com/kyleseneker/tinybpf/bpf), such as bpf.MapLookupElem, or a kfunc, declared as bpfKfunc plus the " +
	"kfunc's name in camel case, such as bpfKfuncBpfTaskFromPid for bpf_task_from_pid: check the name for a typo"

// unconsumedMapHint is the hint for variables in .maps that map-btf did not rewrite into map definitions.
const unconsumedMapHint = "each map must be a package-level variable of its own, a bpf.Map, bpf.MapDef, " +
	"bpf.MapOfMaps, or bpf.ProgArray, as C declares each map as a struct in SEC(\".maps\"); for maps a program " +
	"picks among at run time, use a bpf.MapOfMaps"

// closedWorldModule fails the build for what the transform passes left that none of them recognized, which would
// otherwise reach llc as ordinary IR and fail at load: a call to a function without a body that is not a helper, a
// kfunc, or an LLVM intrinsic, which a loader would look up as a kfunc, and a variable in .maps that is not a map
// definition, such as an array of maps.
func closedWorldModule(m *ir.Module) error {
	var errs []error
	var hints []string
	if calls := unclaimedCalls(m); len(calls) > 0 {
		errs, hints = append(errs, calls...), append(hints, unclaimedCallHint)
	}
	if maps := unconsumedMaps(m); len(maps) > 0 {
		errs, hints = append(errs, maps...), append(hints, unconsumedMapHint)
	}
	return diag.WrapErrors(diag.StageTransform, "closed-world", errs, strings.Join(hints, "; "))
}

// unclaimedCalls returns an error for each function without a body that the program calls and no pass claimed:
// rewrite-helpers turned the calls of helpers into calls by number, kfuncs are named bpfKfunc, and the panics pass's
// callee and LLVM intrinsics stay declarations llc knows.
func unclaimedCalls(m *ir.Module) []error {
	defined := make(map[string]bool, len(m.Functions))
	for _, fn := range m.Functions {
		if !fn.Removed {
			defined[fn.Name] = true
		}
	}
	metaByID := metadataByID(m)
	var errs []error
	reported := make(map[string]bool)
	for _, fn := range m.Functions {
		if fn.Removed {
			continue
		}
		ir.EnsureBlocks(fn)
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				name, ok := calleeName(inst)
				if !ok || defined[name] || reported[name] || isClaimedDeclaration(name) {
					continue
				}
				reported[name] = true
				errs = append(errs, fmt.Errorf("%s has no body, and is not a BPF helper, a kfunc, or an LLVM "+
					"intrinsic%s", strings.TrimPrefix(name, "main."), inParens(sourceLoc(metaByID, inst.Raw))))
			}
		}
	}
	return errs
}

// calleeName returns the name of the function inst calls directly, or false if inst is not a direct call.
func calleeName(inst *ir.Instruction) (string, bool) {
	if inst.Kind != ir.InstCall || inst.Call == nil || !strings.HasPrefix(inst.Call.Callee, "@") {
		return "", false
	}
	mat := reGlobalRef.FindStringSubmatch(inst.Call.Callee)
	if mat == nil {
		return "", false
	}
	return mat[1] + mat[2], true
}

// isClaimedDeclaration reports whether a call to the declaration named name is one llc and the loader know: an LLVM
// intrinsic, the panics pass's callee, which the post-opt passes remove, or a kfunc, which finalize renames.
func isClaimedDeclaration(name string) bool {
	return strings.HasPrefix(name, "llvm.") || name == panicCallee || strings.HasPrefix(name, "main.bpfKfunc")
}

// unconsumedMaps returns an error for each variable in .maps that map-btf did not rewrite into a map definition, a
// struct whose members are pointers, as libbpf reads maps, and for each variable elsewhere that holds maps without
// being one, such as an array of maps, which loaders would create no maps for.
func unconsumedMaps(m *ir.Module) []error {
	metaByID := metadataByID(m)
	typeDefs := make(map[string]*ir.TypeDef, len(m.TypeDefs))
	for _, td := range m.TypeDefs {
		typeDefs[td.Name] = td
	}
	var errs []error
	for _, e := range m.Entries {
		if e.Removed || e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		g := e.Global
		switch {
		case g.Section == ".maps" && !isMapDefinitionType(g.Type):
			errs = append(errs, fmt.Errorf("variable %s is in section .maps, but is not a map%s", g.Name,
				inParens(globalLoc(g, metaByID))))
		case g.Section != ".maps" && holdsMap(g.Type, typeDefs, make(map[string]bool)):
			errs = append(errs, fmt.Errorf("variable %s holds maps, but is not a map%s", g.Name,
				inParens(globalLoc(g, metaByID))))
		}
	}
	return errs
}

// holdsMap reports whether a value of t, an LLVM type, holds a map: t is a map's type, or an array, vector, or struct
// with one in it. typeDefs holds the module's named types, and seen those already looked into.
func holdsMap(t string, typeDefs map[string]*ir.TypeDef, seen map[string]bool) bool {
	t = strings.TrimSpace(t)
	switch {
	case isMapType(t):
		return true
	case strings.HasPrefix(t, "%"):
		td := typeDefs[t]
		if td == nil || seen[t] {
			return false
		}
		seen[t] = true
		return slices.ContainsFunc(td.Fields, func(f string) bool { return holdsMap(f, typeDefs, seen) })
	case strings.HasPrefix(t, "<{") && strings.HasSuffix(t, "}>"):
		return holdsMap(t[1:len(t)-1], typeDefs, seen)
	case strings.HasPrefix(t, "{") && strings.HasSuffix(t, "}"):
		members := splitAggregate(t[1 : len(t)-1])
		return slices.ContainsFunc(members, func(f string) bool { return holdsMap(f, typeDefs, seen) })
	case strings.HasPrefix(t, "[") || strings.HasPrefix(t, "<"):
		_, elem, ok := strings.Cut(t[1:len(t)-1], " x ")
		return ok && holdsMap(elem, typeDefs, seen)
	}
	return false
}

// isMapDefinitionType reports whether t, an LLVM type, is that of a map definition: a struct whose members are
// pointers, which may end in an array of pointers, the values of a map of programs or maps.
func isMapDefinitionType(t string) bool {
	inner, ok := strings.CutPrefix(t, "{ ")
	if !ok {
		return false
	}
	if inner, ok = strings.CutSuffix(inner, " }"); !ok {
		return false
	}
	members := strings.Split(inner, ", ")
	for i, member := range members {
		if member == "ptr" {
			continue
		}
		if i == len(members)-1 && i > 0 && reValuesArray.MatchString(member) {
			continue
		}
		return false
	}
	return true
}

// reValuesArray matches the LLVM type of a map definition's values, an array of pointers.
var reValuesArray = regexp.MustCompile(`^\[\d+ x ptr\]$`)

// globalLoc returns the file and line where g, a Go variable, is declared, such as "prog.go:12", from its debug
// information, or "" without it.
func globalLoc(g *ir.Global, metaByID map[int]*ir.MetadataNode) string {
	gv, err := globalVarDI(g, metaByID)
	if err != nil || gv == nil || gv.Fields["line"] == "" {
		return ""
	}
	file := metaByID[parseMetaID(gv.Fields["file"])]
	if file == nil || file.Fields["filename"] == "" {
		return ""
	}
	return file.Fields["filename"] + ":" + gv.Fields["line"]
}
