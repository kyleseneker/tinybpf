package transform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// unclaimedCallHint is the hint for calls to functions without a body that no pass recognized.
const unclaimedCallHint = "a function without a body must be a helper of the bpf package " +
	"(github.com/kyleseneker/tinybpf/bpf), such as bpf.MapLookupElem, or a kfunc, declared as bpfKfunc plus the " +
	"kfunc's name in camel case, such as bpfKfuncBpfTaskFromPid for bpf_task_from_pid: check the name for a typo"

// mapHolderHint is the hint for variables that hold maps without being one.
const mapHolderHint = "each map must be a package-level variable of its own, a bpf.Map, bpf.MapDef, " +
	"bpf.MapOfMaps, or bpf.ProgArray, as C declares each map as a struct in SEC(\".maps\"); for maps a program " +
	"picks among at run time, use a bpf.MapOfMaps"

// closedWorldModule fails the build for what the transform passes left that none of them recognized, which would
// otherwise reach llc as ordinary IR and fail at load: a call to a function without a body that is not a helper, a
// kfunc, or an LLVM intrinsic, which a loader would look up as a kfunc, and a variable that holds maps without being
// one, such as an array of maps.
func closedWorldModule(m *ir.Module) error {
	var errs []error
	var hints []string
	if calls := unclaimedCalls(m); len(calls) > 0 {
		errs, hints = append(errs, calls...), append(hints, unclaimedCallHint)
	}
	if holders := mapHolders(m); len(holders) > 0 {
		errs, hints = append(errs, holders...), append(hints, mapHolderHint)
	}
	return fail.WrapErrors(diag.StageTransform, errs, strings.Join(hints, "; "))
}

// unclaimedCalls returns an error for each function without a body that the program calls and no pass claimed:
// rewrite-helpers turned the calls of helpers into calls by number, kfuncs are named bpfKfunc, and the panics pass's
// callee and LLVM intrinsics stay declarations llc knows.
func unclaimedCalls(m *ir.Module) []error {
	defined := m.FunctionsByName()
	var errs []error
	reported := make(map[string]bool)
	for _, fn := range m.Functions {
		for _, block := range fn.Blocks {
			for _, inst := range block.Instructions {
				name := inst.CalleeName()
				if name == "" || defined[name] != nil || reported[name] || isClaimedDeclaration(name) {
					continue
				}
				reported[name] = true
				errs = append(errs, fmt.Errorf("%s has no body, and is not a BPF helper, a kfunc, or an LLVM "+
					"intrinsic%s", strings.TrimPrefix(name, "main."), inParens(sourceLoc(m, inst))))
			}
		}
	}
	return errs
}

// isClaimedDeclaration reports whether a call to the declaration named name is one llc and the loader know: a kfunc,
// which kfuncs names for the kernel function, an LLVM intrinsic, or the panics pass's callee, which the post-opt
// passes remove. A helper's or CO-RE check's call is left only if no pass knew it.
func isClaimedDeclaration(name string) bool {
	switch kind, _ := declOf(name); kind {
	case kfuncDecl, intrinsicDecl, panicDecl:
		return true
	}
	return false
}

// mapHolders returns an error for each variable outside .maps that holds maps without being one, such as an array of
// maps, which loaders would create no maps for. The sections pass put every map in .maps.
func mapHolders(m *ir.Module) []error {
	typeDefs := m.TypeDefsByName()
	var errs []error
	for _, e := range m.Entries {
		if e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		g := e.Global
		if t, err := ir.ParseType(g.Type); err == nil && g.Section != ".maps" && holdsMap(t, typeDefs, map[string]bool{}) {
			errs = append(errs, fmt.Errorf("variable %s holds maps, but is not a map%s", g.Name,
				inParens(globalLoc(m, g))))
		}
	}
	return errs
}

// holdsMap reports whether a value of t holds a map: t is a map's type, or an array, vector, or struct with one in it.
// typeDefs holds the module's named types, and seen those already looked into.
func holdsMap(t *ir.Type, typeDefs map[string]*ir.TypeDef, seen map[string]bool) bool {
	switch t.Kind {
	case ir.NamedType:
		if isMapType(t.Name) {
			return true
		}
		td := typeDefs[t.Name]
		if td == nil || td.Type == nil || seen[t.Name] {
			return false
		}
		seen[t.Name] = true
		return holdsMap(td.Type, typeDefs, seen)
	case ir.StructType:
		return slices.ContainsFunc(t.Fields, func(f *ir.Type) bool { return holdsMap(f, typeDefs, seen) })
	case ir.ArrayType, ir.VectorType:
		return holdsMap(t.Elem, typeDefs, seen)
	}
	return false
}
