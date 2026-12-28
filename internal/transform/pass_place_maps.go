package transform

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kyleseneker/tinybpf/diag"
	"github.com/kyleseneker/tinybpf/internal/fail"
	"github.com/kyleseneker/tinybpf/internal/ir"
)

// mapSectionHint is the hint for maps outside .maps, and other variables in it.
const mapSectionHint = "a map goes in section .maps, which tinybpf gives it, and a variable that is no map goes " +
	"elsewhere: remove the variable's //go:section"

// mapHolderHint is the hint for variables that hold maps without being one.
const mapHolderHint = "each map must be a package-level variable of its own, a bpf.Map, bpf.MapDef, " +
	"bpf.MapOfMaps, or bpf.ProgArray, as C declares each map as a struct in SEC(\".maps\"); for maps a program " +
	"picks among at run time, use a bpf.MapOfMaps"

// placeMapsModule places each map, a variable of a map's type, in section .maps with external linkage, as libbpf reads
// maps, and returns an error for a map that //go:section put in another section, for a variable in .maps that is not a
// map, and for one that holds maps without being one, such as an array of maps, which loaders would create no maps for,
// at its Go line. The map passes read only the maps it places there.
func placeMapsModule(m *ir.Module) error {
	var misplaced, holders []error
	for _, e := range m.Entries {
		if e.Kind != ir.TopGlobal || e.Global == nil {
			continue
		}
		g := e.Global
		isMap := isMapType(globalTypeName(m, g))
		switch {
		case isMap && g.Section != "" && g.Section != ".maps":
			misplaced = append(misplaced, fmt.Errorf("map %s is in section %s, but a map goes in .maps%s", g.Name, g.Section,
				goLine(globalLoc(m, g))))
		case !isMap && g.Section == ".maps":
			misplaced = append(misplaced, fmt.Errorf("variable %s is in section .maps, but is not a map%s", g.Name,
				goLine(globalLoc(m, g))))
		case isMap:
			g.Linkage = strings.Replace(g.Linkage, "internal ", "", 1)
			g.Section = ".maps"
		case globalHoldsMap(m, g):
			holders = append(holders, fmt.Errorf("variable %s holds maps, but is not a map%s", g.Name,
				goLine(globalLoc(m, g))))
		}
	}
	var hints []string
	if len(misplaced) > 0 {
		hints = append(hints, mapSectionHint)
	}
	if len(holders) > 0 {
		hints = append(hints, mapHolderHint)
	}
	return fail.WrapErrors(diag.StageTransform, append(misplaced, holders...), strings.Join(hints, "; "))
}

// globalHoldsMap reports whether g, a global of m, holds a map, by its debug type, or, like typeName, by its LLVM type if
// it has none.
func globalHoldsMap(m *ir.Module, g *ir.Global) bool {
	if ref := globalType(m, g); ref != "" {
		return holdsMap(m, ref)
	}
	t, err := ir.ParseType(g.Type)
	return err == nil && newIRLayout(m).holdsMap(t)
}

// holdsMap reports whether a value holds a map, given its debug type, the node of m that ref refers to: that of a map, or
// of an array or struct with one in it.
func holdsMap(m *ir.Module, ref string) bool {
	t := m.Meta(ref)
	if t == nil {
		return false
	}
	switch t.Fields["tag"] {
	case "DW_TAG_typedef":
		return isMapType(t.Fields["name"]) || holdsMap(m, t.Fields["baseType"])
	case "DW_TAG_member", "DW_TAG_array_type":
		return holdsMap(m, t.Fields["baseType"])
	case "DW_TAG_structure_type":
		return slices.ContainsFunc(elements(m, t), func(f *ir.MetadataNode) bool { return holdsMap(m, f.Ref()) })
	}
	return false
}
